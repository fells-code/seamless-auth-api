import { Op } from 'sequelize';
import request from 'supertest';
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { Application } from 'express';
import { createApp } from '../../../src/app';
import { Session } from '../../../src/models/sessions';
import { User } from '../../../src/models/users';
import { buildUser } from '../../factories/userFactory';
import { AuthEvent } from '../../../src/models/authEvents';
import {
  getAuthEventSummary,
  getAuthEventTimeseries,
} from '../../../src/controllers/internalMetrics.js';
import { EXPECTED_FRICTION } from '../../../src/controllers/internalSecurity.js';
import { getFunnelMetrics } from '../../../src/services/funnelMetrics.js';
import { getLifetimeMetrics } from '../../../src/services/lifetimeMetrics.js';
import { getSignInMetrics } from '../../../src/services/signInMetrics.js';

vi.mock('../../../src/services/funnelMetrics.js', () => ({
  getFunnelMetrics: vi.fn(),
}));

vi.mock('../../../src/services/lifetimeMetrics.js', () => ({
  getLifetimeMetrics: vi.fn(),
}));

vi.mock('../../../src/services/signInMetrics.js', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../src/services/signInMetrics.js')>();

  return { ...actual, getSignInMetrics: vi.fn() };
});

let app: Application;

vi.mock('../../../src/middleware/attachAuthMiddleware.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../../src/middleware/attachAuthMiddleware.js')>();

  return {
    ...actual,
    attachAuthMiddleware: () => (req: any, _res: any, next: any) => {
      req.user = buildUser();
      req.sessionId = 'session-1';
      next();
    },
  };
});

beforeAll(async () => {
  app = await createApp();
});

beforeEach(() => {
  vi.clearAllMocks();
});

describe('GET /internal/auth-events/summary', () => {
  it('returns summary', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([
      {
        type: 'login_success',
        get: (key: string) => (key === 'count' ? '5' : 'login_success'),
      },
    ]);

    const res = await request(app).get('/internal/auth-events/summary');

    expect(res.status).toBe(200);
    expect(res.body.summary[0].count).toBe(5);
  });

  it('returns 400 for invalid query', async () => {
    const res = await request(app).get('/internal/auth-events/summary?from=bad');

    expect(res.status).toBe(400);
  });
});

describe('GET /internal/auth-events/timeseries', () => {
  it('returns timeseries', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);

    const res = await request(app).get('/internal/auth-events/timeseries');

    expect(res.status).toBe(200);
    expect(res.body.timeseries).toBeDefined();
  });

  it('returns 400 for invalid query', async () => {
    const res = await request(app).get('/internal/auth-events/timeseries?interval=bad');

    expect(res.status).toBe(400);
  });
});

describe('GET /internal/auth-events/login-stats', () => {
  it('returns login stats', async () => {
    (AuthEvent.count as any)
      .mockResolvedValueOnce(10) // success
      .mockResolvedValueOnce(5); // failed

    const res = await request(app).get('/internal/auth-events/login-stats');

    expect(res.status).toBe(200);
    expect(res.body.success).toBe(10);
    expect(res.body.failed).toBe(5);
    expect(res.body.successRate).toBeCloseTo(10 / 15);
  });

  // login_success is the pre-auth step resolving which methods an identifier may use,
  // before any factor is presented, so a rate built from it measures identifier
  // resolution rather than who got in.
  it('counts completed sign-ins rather than the pre-auth step', async () => {
    (AuthEvent.count as any).mockResolvedValue(1);

    await request(app).get('/internal/auth-events/login-stats');

    const countedTypes = (AuthEvent.count as any).mock.calls.flatMap(
      (call: any) => call[0].where.type[Op.in] as string[],
    );

    expect(countedTypes).toContain('webauthn_login_success');
    expect(countedTypes).toContain('verify_otp_failed');
    expect(countedTypes).not.toContain('login_success');
    expect(countedTypes).not.toContain('login_failed');
  });
});

describe('GET /internal/metrics/funnel', () => {
  const metrics = {
    timeToRegistration: { count: 3, medianSeconds: 90, p90Seconds: 258 },
    timeToLogin: { count: 2, medianSeconds: 25, p90Seconds: 29 },
    passkeyAdoption: { users: 5, withPasskey: 3, rate: 0.6 },
    timeToFirstPasskey: { count: 3, medianSeconds: 86400, p90Seconds: 86400 },
  };

  it('returns the funnel blocks over all time when no window is given', async () => {
    vi.mocked(getFunnelMetrics).mockResolvedValue(metrics);

    const res = await request(app).get('/internal/metrics/funnel');

    expect(res.status).toBe(200);
    expect(res.body).toEqual(metrics);
    expect(getFunnelMetrics).toHaveBeenCalledWith({ from: undefined, to: undefined });
  });

  it('passes the window through as dates', async () => {
    vi.mocked(getFunnelMetrics).mockResolvedValue(metrics);

    const res = await request(app).get(
      '/internal/metrics/funnel?from=2026-09-01T00:00:00.000Z&to=2026-09-08T00:00:00.000Z',
    );

    expect(res.status).toBe(200);
    expect(getFunnelMetrics).toHaveBeenCalledWith({
      from: new Date('2026-09-01T00:00:00.000Z'),
      to: new Date('2026-09-08T00:00:00.000Z'),
    });
  });

  it('serialises an empty deployment without NaN', async () => {
    const empty = { count: 0, medianSeconds: null, p90Seconds: null };

    vi.mocked(getFunnelMetrics).mockResolvedValue({
      timeToRegistration: empty,
      timeToLogin: empty,
      passkeyAdoption: { users: 0, withPasskey: 0, rate: 0 },
      timeToFirstPasskey: empty,
    });

    const res = await request(app).get('/internal/metrics/funnel');

    expect(res.status).toBe(200);
    expect(res.body.timeToRegistration).toEqual(empty);
    expect(res.body.passkeyAdoption.rate).toBe(0);
  });

  it.each([
    ['an unparseable bound', 'from=bad'],
    ['an inverted window', 'from=2026-09-08T00:00:00.000Z&to=2026-09-01T00:00:00.000Z'],
    ['a window wider than a year', 'from=2024-01-01T00:00:00.000Z&to=2026-01-02T00:00:00.000Z'],
  ])('returns 400 for %s', async (_label, search) => {
    const res = await request(app).get(`/internal/metrics/funnel?${search}`);

    expect(res.status).toBe(400);
    expect(getFunnelMetrics).not.toHaveBeenCalled();
  });

  it('returns 500 when the queries fail', async () => {
    vi.mocked(getFunnelMetrics).mockRejectedValue(new Error('connection refused'));

    const res = await request(app).get('/internal/metrics/funnel');

    expect(res.status).toBe(500);
    expect(res.body).toEqual({ error: 'Failed to compute funnel metrics' });
  });
});

describe('GET /internal/metrics/sign-ins', () => {
  const metrics = {
    deploymentId: 'gen-42',
    attempts: { started: 60, delivered: 20, presented: 55, completed: 48 },
    signIns: { success: 48, failed: 7, successRate: 48 / 55 },
    breakdown: [
      {
        method: 'passkey' as const,
        deviceClass: 'ios',
        mailProvider: 'gmail',
        owner: false,
        success: 40,
        failed: 2,
      },
      {
        method: 'otp' as const,
        deviceClass: null,
        mailProvider: null,
        owner: null,
        success: 8,
        failed: 5,
      },
    ],
  };

  it('returns the breakdown over all time when no window is given', async () => {
    vi.mocked(getSignInMetrics).mockResolvedValue(metrics);

    const res = await request(app).get('/internal/metrics/sign-ins');

    expect(res.status).toBe(200);
    expect(res.body).toEqual(metrics);
    expect(getSignInMetrics).toHaveBeenCalledWith({ from: undefined, to: undefined });
  });

  it('passes the window through as dates', async () => {
    vi.mocked(getSignInMetrics).mockResolvedValue(metrics);

    const res = await request(app).get(
      '/internal/metrics/sign-ins?from=2026-09-01T00:00:00.000Z&to=2026-09-08T00:00:00.000Z',
    );

    expect(res.status).toBe(200);
    expect(getSignInMetrics).toHaveBeenCalledWith({
      from: new Date('2026-09-01T00:00:00.000Z'),
      to: new Date('2026-09-08T00:00:00.000Z'),
    });
  });

  it('serialises an empty deployment with a null deployment id and no NaN', async () => {
    vi.mocked(getSignInMetrics).mockResolvedValue({
      deploymentId: null,
      attempts: { started: 0, delivered: 0, presented: 0, completed: 0 },
      signIns: { success: 0, failed: 0, successRate: 0 },
      breakdown: [],
    });

    const res = await request(app).get('/internal/metrics/sign-ins');

    expect(res.status).toBe(200);
    expect(res.body.deploymentId).toBeNull();
    expect(res.body.signIns.successRate).toBe(0);
    expect(res.body.breakdown).toEqual([]);
  });

  it.each([
    ['an unparseable bound', 'from=bad'],
    ['an inverted window', 'from=2026-09-08T00:00:00.000Z&to=2026-09-01T00:00:00.000Z'],
    ['a window wider than a year', 'from=2024-01-01T00:00:00.000Z&to=2026-01-02T00:00:00.000Z'],
  ])('returns 400 for %s', async (_label, search) => {
    const res = await request(app).get(`/internal/metrics/sign-ins?${search}`);

    expect(res.status).toBe(400);
    expect(getSignInMetrics).not.toHaveBeenCalled();
  });

  it('returns 500 when the queries fail', async () => {
    vi.mocked(getSignInMetrics).mockRejectedValue(new Error('connection refused'));

    const res = await request(app).get('/internal/metrics/sign-ins');

    expect(res.status).toBe(500);
    expect(res.body).toEqual({ error: 'Failed to compute sign-in metrics' });
  });
});

describe('GET /internal/security/anomalies', () => {
  it('returns anomalies', async () => {
    const rows = [
      {
        user_id: 'user_1',
        type: 'login_failed',
        ip_address: '192.168.1.10',
        user_agent: 'Mozilla/5.0 Chrome',
        metadata: { reason: 'invalid_password' },
        created_at: new Date('2026-03-29T10:00:00Z'),
      },
      {
        user_id: 'user_2',
        type: 'jwt_failed',
        ip_address: '192.168.1.11',
        user_agent: 'Mozilla/5.0 Firefox',
        metadata: { reason: 'invalid_signature' },
        created_at: new Date('2026-03-29T10:05:00Z'),
      },
      {
        user_id: null,
        type: 'suspicious_ip',
        ip_address: '10.0.0.5',
        user_agent: null,
        metadata: { flagged: true },
        created_at: new Date('2026-03-29T10:10:00Z'),
      },
      {
        user_id: 'user_3',
        type: 'otp_failed',
        ip_address: '172.16.0.3',
        user_agent: 'Safari',
        metadata: { attempts: 3 },
        created_at: new Date('2026-03-29T10:15:00Z'),
      },
      {
        user_id: 'user_4',
        type: 'refresh_token_failed',
        ip_address: '192.168.1.20',
        user_agent: 'Mozilla/5.0 Edge',
        metadata: { expired: true },
        created_at: new Date('2026-03-29T10:20:00Z'),
      },
      {
        user_id: null,
        type: 'suspicious_device',
        ip_address: '203.0.113.42',
        user_agent: 'Unknown',
        metadata: { anomaly: 'new_device' },
        created_at: new Date('2026-03-29T10:25:00Z'),
      },
      {
        user_id: 'user_5',
        type: 'webauthn_login_failed',
        ip_address: '198.51.100.8',
        user_agent: 'Mozilla/5.0 Chrome',
        metadata: { challenge_failed: true },
        created_at: new Date('2026-03-29T10:30:00Z'),
      },
    ];
    (AuthEvent.findAndCountAll as any).mockResolvedValue({ rows, count: rows.length });

    const res = await request(app).get('/internal/security/anomalies');

    expect(res.status).toBe(200);
    expect(res.body.total).toBe(7);
    expect(res.body.suspiciousEvents).toHaveLength(7);
  });

  it('defaults to the last 24 hours, 200 at a time', async () => {
    (AuthEvent.findAndCountAll as any).mockResolvedValue({ rows: [], count: 0 });

    const res = await request(app).get('/internal/security/anomalies');

    const { where, limit, offset } = (AuthEvent.findAndCountAll as any).mock.calls[0][0];
    const range = where.created_at;
    const start = range[Object.getOwnPropertySymbols(range)[0]];
    const end = range[Object.getOwnPropertySymbols(range)[1]];
    expect(end.getTime() - start.getTime()).toBe(24 * 60 * 60 * 1000);
    expect({ limit, offset }).toEqual({ limit: 200, offset: 0 });
    expect(res.body).toEqual(
      expect.objectContaining({
        limit: 200,
        offset: 0,
        window: { from: start.toISOString(), to: end.toISOString() },
      }),
    );
  });

  it('leaves recovered sign-in failures and the decoy before a sign-up out of the feed', async () => {
    (AuthEvent.findAndCountAll as any).mockResolvedValue({ rows: [], count: 0 });

    await request(app).get('/internal/security/anomalies');

    const options = (AuthEvent.findAndCountAll as any).mock.calls[0][0];
    expect(options.where[Op.and]).toEqual([EXPECTED_FRICTION]);
    expect(options.replacements).toEqual({
      signInFailureTypes: expect.arrayContaining(['verify_otp_failed', 'totp_failed']),
      signInSuccessTypes: expect.arrayContaining(['verify_otp_success', 'totp_success']),
      recoveredFailureAllowance: 2,
      decoyNoUserReason: 'No user found for identifier',
      decoySignUpWindowMinutes: 10,
    });
  });

  it('pages through a requested window and reports every match in total', async () => {
    (AuthEvent.findAndCountAll as any).mockResolvedValue({ rows: [], count: 950 });

    const res = await request(app).get('/internal/security/anomalies').query({
      from: '2026-03-01T00:00:00.000Z',
      to: '2026-03-08T00:00:00.000Z',
      limit: '50',
      offset: '100',
    });

    expect(res.status).toBe(200);
    expect(res.body).toEqual(
      expect.objectContaining({
        total: 950,
        limit: 50,
        offset: 100,
        window: { from: '2026-03-01T00:00:00.000Z', to: '2026-03-08T00:00:00.000Z' },
      }),
    );
    expect(AuthEvent.findAndCountAll).toHaveBeenCalledWith(
      expect.objectContaining({ limit: 50, offset: 100 }),
    );
  });

  it('rejects a reversed range or an oversized page', async () => {
    const reversed = await request(app).get('/internal/security/anomalies').query({
      from: '2026-03-08T00:00:00.000Z',
      to: '2026-03-01T00:00:00.000Z',
    });
    const oversized = await request(app)
      .get('/internal/security/anomalies')
      .query({ limit: '1000' });

    expect(reversed.status).toBe(400);
    expect(oversized.status).toBe(400);
    expect(AuthEvent.findAndCountAll).not.toHaveBeenCalled();
  });
});

describe('GET /internal/metrics/dashboard with a range', () => {
  it('reports the requested window beside the unchanged 24 hour figures', async () => {
    (User.count as any)
      .mockResolvedValueOnce(100) // totalUsers
      .mockResolvedValueOnce(5) // newUsers, last 24h
      .mockResolvedValueOnce(40); // newUsers, requested window
    (Session.count as any).mockResolvedValue(20);
    (AuthEvent.count as any)
      .mockResolvedValueOnce(50) // last 24h: success
      .mockResolvedValueOnce(25) // last 24h: failed
      .mockResolvedValueOnce(10) // last 24h: otp
      .mockResolvedValueOnce(15) // last 24h: passkey
      .mockResolvedValueOnce(600) // window: success
      .mockResolvedValueOnce(200) // window: failed
      .mockResolvedValueOnce(90) // window: otp
      .mockResolvedValueOnce(400); // window: passkey
    const controller = await import('../../../src/controllers/admin.js');
    vi.spyOn(controller, 'getDatabaseSize').mockResolvedValue(1);

    const res = await request(app).get('/internal/metrics/dashboard').query({
      from: '2026-03-01T00:00:00.000Z',
      to: '2026-03-08T00:00:00.000Z',
    });

    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({
      newUsers24h: 5,
      loginSuccess24h: 50,
      loginFailed24h: 25,
      successRate24h: 50 / 75,
      window: { from: '2026-03-01T00:00:00.000Z', to: '2026-03-08T00:00:00.000Z' },
      newUsers: 40,
      loginSuccess: 600,
      loginFailed: 200,
      successRate: 600 / 800,
      otpUsage: 90,
      passkeyUsage: 400,
    });
  });

  it('answers the ranged fields from the last 24 hours when no range is given', async () => {
    (User.count as any).mockResolvedValueOnce(100).mockResolvedValueOnce(5);
    (Session.count as any).mockResolvedValue(20);
    (AuthEvent.count as any)
      .mockResolvedValueOnce(50)
      .mockResolvedValueOnce(25)
      .mockResolvedValueOnce(10)
      .mockResolvedValueOnce(15);
    const controller = await import('../../../src/controllers/admin.js');
    vi.spyOn(controller, 'getDatabaseSize').mockResolvedValue(1);

    const res = await request(app).get('/internal/metrics/dashboard');

    expect(res.body).toMatchObject({ newUsers: 5, loginSuccess: 50, passkeyUsage: 15 });
    expect(AuthEvent.count).toHaveBeenCalledTimes(4);
  });

  it('rejects a range wider than the maximum window', async () => {
    const res = await request(app).get('/internal/metrics/dashboard').query({
      from: '2024-01-01T00:00:00.000Z',
      to: '2026-01-01T00:00:00.000Z',
    });

    expect(res.status).toBe(400);
  });
});

describe('GET /internal/metrics/dashboard', () => {
  it('returns dashboard metrics', async () => {
    (User.count as any)
      .mockResolvedValueOnce(100) // totalUsers
      .mockResolvedValueOnce(5); // newUsers24h

    (Session.count as any).mockResolvedValue(20); // activeSessions

    (AuthEvent.count as any)
      .mockResolvedValueOnce(50) // loginSuccess24h
      .mockResolvedValueOnce(25) // loginFailed24h
      .mockResolvedValueOnce(10) // otpUsage24h
      .mockResolvedValueOnce(15); // passkeyUsage24h

    // 🔥 mock DB size
    const controller = await import('../../../src/controllers/admin.js');
    vi.spyOn(controller, 'getDatabaseSize').mockResolvedValue(123456);

    const res = await request(app).get('/internal/metrics/dashboard');

    expect(res.status).toBe(200);

    expect(res.body).toMatchObject({
      totalUsers: 100,
      activeSessions: 20,
      newUsers24h: 5,
      loginSuccess24h: 50,
      loginFailed24h: 25,
      successRate24h: 50 / 75,
      otpUsage24h: 10,
      passkeyUsage24h: 15,
      databaseSize: 123456,
    });

    // Rotation leaves the superseded row unrevoked, so counting on revokedAt alone
    // reported every session a user had ever refreshed into existence as active.
    expect(Session.count).toHaveBeenCalledWith({
      where: expect.objectContaining({
        revokedAt: null,
        replacedBySessionId: null,
      }),
    });

    // An exact type, not a LIKE. The wildcards matched nothing extra and only ruled
    // out an equality match on an enumerated column.
    expect(AuthEvent.count).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({ type: 'webauthn_login_success' }),
      }),
    );
  });

  it('returns 500 when query fails', async () => {
    (User.count as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/internal/metrics/dashboard');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch dashboard metrics');
  });
});

describe('GET /internal/auth-events/grouped', () => {
  const countRow = (type: string, count: string) => ({
    type,
    get: (key: string) => (key === 'count' ? count : type),
  });

  it('rolls counts up into categories and outcomes', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([
      countRow('login_success', '4'),
      countRow('otp_success', '3'),
      countRow('webauthn_login_success', '2'),
      countRow('magic_link_requested', '1'),
      countRow('system_config_updated', '1'),
      countRow('login_suspicious', '5'),
      countRow('unknown', '1'),
    ]);

    const res = await request(app).get('/internal/auth-events/grouped');
    const byType = Object.fromEntries(
      res.body.summary.map((row: { type: string; count: number }) => [row.type, row.count]),
    );
    const outcomes = Object.fromEntries(
      res.body.outcomes.map((row: { type: string; count: number }) => [row.type, row.count]),
    );

    expect(res.status).toBe(200);
    expect(byType).toEqual({
      login: 4,
      otp: 3,
      webauthn: 2,
      magicLink: 1,
      system: 1,
      suspicious: 5,
      other: 1,
    });
    expect(outcomes).toEqual({ success: 9, suspicious: 5, other: 3 });
  });

  it('counts in the database rather than loading every event', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);

    await request(app).get('/internal/auth-events/grouped');

    expect((AuthEvent.findAll as any).mock.calls[0][0].group).toEqual(['type']);
  });

  it('applies a from/to created_at filter', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);

    const res = await request(app)
      .get('/internal/auth-events/grouped')
      .query({ from: '2026-01-01', to: '2026-02-01' });

    expect(res.status).toBe(200);
    expect((AuthEvent.findAll as any).mock.calls[0][0].where.created_at).toBeDefined();
  });

  it('returns 400 for an invalid query', async () => {
    const res = await request(app).get('/internal/auth-events/grouped?from=bad');

    expect(res.status).toBe(400);
  });

  it('returns 500 when grouping fails', async () => {
    (AuthEvent.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/internal/auth-events/grouped');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to group events');
  });
});

describe('GET /internal/auth-events/summary (additional branches)', () => {
  it('applies a from/to created_at filter', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);

    const res = await request(app)
      .get('/internal/auth-events/summary')
      .query({ from: '2026-01-01', to: '2026-02-01' });

    expect(res.status).toBe(200);
    expect((AuthEvent.findAll as any).mock.calls[0][0].where.created_at).toBeDefined();
  });

  it('returns 500 when the summary query fails', async () => {
    (AuthEvent.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/internal/auth-events/summary');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch summary');
  });
});

describe('GET /internal/auth-events/timeseries (additional branches)', () => {
  const bucketRow = (bucket: string, type: string, count: string) => ({
    get: (k: string) => (k === 'bucket' ? bucket : k === 'type' ? type : count),
  });

  it('fills daily buckets across the requested window', async () => {
    const key = '2026-01-05T00:00:00.000Z';

    (AuthEvent.findAll as any).mockResolvedValue([
      bucketRow(key, 'login_success', '5'),
      bucketRow(key, 'login_failed', '3'),
    ]);

    const res = await request(app)
      .get('/internal/auth-events/timeseries')
      .query({ interval: 'day', from: '2026-01-01', to: '2026-02-01', userId: 'user-1' });

    expect(res.status).toBe(200);
    // Jan 1 through Feb 1 inclusive, rather than a now-relative 30-day window.
    expect(res.body.timeseries).toHaveLength(32);
    expect(res.body.timeseries[0].bucket).toBe('2026-01-01T00:00:00.000Z');
    expect(res.body.timeseries.at(-1).bucket).toBe('2026-02-01T00:00:00.000Z');

    const filled = res.body.timeseries.find((b: any) => b.bucket === key);
    expect(filled).toMatchObject({ success: 5, failed: 3, total: 8, categories: { login: 8 } });
    expect((AuthEvent.findAll as any).mock.calls[0][0].where.user_id).toBe('user-1');
  });

  it('defaults to the last 24 hourly buckets when no window is given', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);

    const res = await request(app).get('/internal/auth-events/timeseries');

    expect(res.status).toBe(200);
    expect(res.body.timeseries).toHaveLength(24);
  });

  it('counts non-login outcomes, not just the login pair', async () => {
    const key = '2026-01-05T00:00:00.000Z';

    (AuthEvent.findAll as any).mockResolvedValue([
      bucketRow(key, 'otp_success', '4'),
      bucketRow(key, 'webauthn_login_success', '2'),
      bucketRow(key, 'magic_link_requested', '1'),
    ]);

    const res = await request(app)
      .get('/internal/auth-events/timeseries')
      .query({ interval: 'day', from: '2026-01-05', to: '2026-01-05' });

    expect(res.status).toBe(200);
    expect(res.body.timeseries).toHaveLength(1);
    expect(res.body.timeseries[0]).toMatchObject({
      bucket: key,
      // otp_success and webauthn_login_success are successes. Matching only the two
      // login literals reported zero here while total counted all seven.
      success: 6,
      failed: 0,
      total: 7,
      categories: { otp: 4, webauthn: 2, magicLink: 1 },
    });
  });

  it('returns 500 when the timeseries query fails', async () => {
    (AuthEvent.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/internal/auth-events/timeseries');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch timeseries');
  });
});

describe('GET /internal/auth-events/login-stats (additional branches)', () => {
  it('returns 500 when the login stats query fails', async () => {
    (AuthEvent.count as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/internal/auth-events/login-stats');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to compute login stats');
  });

  it('reports a zero success rate when there are no logins', async () => {
    (AuthEvent.count as any).mockResolvedValueOnce(0).mockResolvedValueOnce(0);

    const res = await request(app).get('/internal/auth-events/login-stats');

    expect(res.status).toBe(200);
    expect(res.body.successRate).toBe(0);
  });
});

describe('GET /internal/security/anomalies (additional branches)', () => {
  it('returns 500 when the anomaly query fails', async () => {
    (AuthEvent.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/internal/security/anomalies');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to detect anomalies');
  });
});

describe('internal metrics query guards (direct invocation)', () => {
  function mockRes() {
    const res: any = {};
    res.status = vi.fn().mockReturnValue(res);
    res.json = vi.fn().mockReturnValue(res);
    return res;
  }

  it('rejects an invalid summary query', async () => {
    const res = mockRes();

    await getAuthEventSummary({ query: { from: 'not-a-date' } } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid query params' });
  });

  it('rejects an invalid timeseries query', async () => {
    const res = mockRes();

    await getAuthEventTimeseries({ query: { interval: 'decade' } } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid query params' });
  });
});

describe('GET /internal/metrics/dashboard (additional branches)', () => {
  it('reports a zero success rate when there are no logins in the window', async () => {
    (User.count as any).mockResolvedValueOnce(10).mockResolvedValueOnce(0);
    (Session.count as any).mockResolvedValue(0);
    (AuthEvent.count as any)
      .mockResolvedValueOnce(0) // loginSuccess24h
      .mockResolvedValueOnce(0) // loginFailed24h
      .mockResolvedValueOnce(0) // otpUsage24h
      .mockResolvedValueOnce(0); // passkeyUsage24h

    const controller = await import('../../../src/controllers/admin.js');
    vi.spyOn(controller, 'getDatabaseSize').mockResolvedValue(1);

    const res = await request(app).get('/internal/metrics/dashboard');

    expect(res.status).toBe(200);
    expect(res.body.successRate24h).toBe(0);
  });
});

describe('GET /internal/metrics/lifetime', () => {
  it('returns the lifetime totals', async () => {
    const totals = {
      countedSince: '2026-01-02T03:04:05.000Z',
      usersCreated: 120,
      loginSuccess: 900,
      loginFailed: 100,
      successRate: 0.9,
      otpUsage: 300,
      passkeyUsage: 500,
      events: 4000,
    };
    vi.mocked(getLifetimeMetrics).mockResolvedValue(totals);

    const res = await request(app).get('/internal/metrics/lifetime');

    expect(res.status).toBe(200);
    expect(res.body).toEqual(totals);
  });

  it('returns 500 when the totals cannot be read', async () => {
    vi.mocked(getLifetimeMetrics).mockRejectedValue(new Error('db down'));

    const res = await request(app).get('/internal/metrics/lifetime');

    expect(res.status).toBe(500);
    expect(res.body).toEqual({ error: 'Failed to read lifetime metrics' });
  });
});
