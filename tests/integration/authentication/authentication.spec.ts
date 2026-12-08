import request from 'supertest';
import { describe, it, expect, beforeAll, beforeEach, vi } from 'vitest';
import { getSystemConfig } from '../../../src/config/getSystemConfig';
import { Application } from 'express';
import { Credential } from '../../../src/models/credentials';
import { createApp } from '../../../src/app';
import { EPHEMERAL_TOKEN_TTL_SECONDS } from '../../../src/lib/ephemeralTokenTtl';
import { OrganizationMembership } from '../../../src/models/organizationMemberships';
import { Session } from '../../../src/models/sessions';
import { User } from '../../../src/models/users';
import { buildUser } from '../../factories/userFactory';
import {
  createRefreshTokenLookup,
  generateRefreshToken,
  signAccessToken,
  signEphemeralToken,
} from '../../../src/lib/token';
import {
  claimSessionRotation,
  findRefreshSessionByToken,
  hardRevokeSession,
  replayRefreshRotation,
  revokeSessionChain,
} from '../../../src/services/sessionService';
import { AuthEvent } from '../../../src/models/authEvents';
import { AuthFailure } from '../../../src/models/authFailures';
import { AuthEventService } from '../../../src/services/authEventService';
import { lookupRefFor } from '../../../src/services/decoyPrincipal';
import { logoutCurrentSession } from '../../../src/controllers/authentication';
import { resolveCurrentSession } from '../../../src/services/oidcAuthContext';
import { recordProviderActivity } from '../../../src/services/oidcSigning';

let app: Application;

function buildRes() {
  const res: any = {};
  res.status = vi.fn().mockReturnValue(res);
  res.json = vi.fn().mockReturnValue(res);
  return res;
}

function buildReq(overrides: Record<string, unknown> = {}) {
  return {
    body: {},
    ip: '127.0.0.1',
    headers: {},
    get: () => undefined,
    ...overrides,
  } as any;
}

vi.mock('../../../src/services/oidcAuthContext.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/services/oidcAuthContext.js')>()),
  resolveCurrentSession: vi.fn(),
}));

vi.mock('../../../src/services/oidcSigning.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/services/oidcSigning.js')>()),
  recordProviderActivity: vi.fn(),
}));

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
  vi.resetModules();
  vi.clearAllMocks();
  (AuthEvent.count as any).mockResolvedValue(0);
});

describe('POST /login', () => {
  it('rejects missing identifier', async () => {
    const res = await request(app).post('/login').send({ identifier: '' });

    expect(res.status).toBe(403);
  });

  it('rejects invalid identifier', async () => {
    const res = await request(app).post('/login').send({ identifier: 'bad' });

    expect(res.status).toBe(400);
  });

  it('answers an unknown identifier with a decoy pre-auth token', async () => {
    (User.findOne as any).mockResolvedValue(null);
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(200);
    expect(res.body.token).toBe('token');
    expect(res.body.identifierType).toBe('email');
  });

  it('answers an unverified account with a decoy pre-auth token', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: false }));
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(200);
    expect(res.body.token).toBe('token');
  });

  it('rejects passkey required but missing credential', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue(null);
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: false,
    });

    const res = await request(app).post('/login').send({
      identifier: 'test@example.com',
      passkeyAvailable: true,
    });

    // The account is real but has no usable continuation method, which used to answer
    // 401 and so separated it from an unknown identifier. Both are decoys now.
    expect(res.status).toBe(200);
    expect(res.body.loginMethods).toEqual(['passkey']);
  });

  it('does not let the request body downgrade a passkey-only policy', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      login_methods: ['passkey', 'magic_link', 'email_otp'],
      passkey_login_fallback_enabled: false,
    });

    const res = await request(app).post('/login').send({
      identifier: 'test@example.com',
      passkeyAvailable: false,
    });

    expect(res.status).toBe(200);
    expect(res.body.loginMethods).toEqual(['passkey']);
    expect(res.body.loginMethods).not.toContain('email_otp');
    expect(res.body.loginMethods).not.toContain('magic_link');
  });

  it('logs in successfully', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});

    (signEphemeralToken as any).mockResolvedValue('token');

    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
    });

    const res = await request(app).post('/login').send({
      identifier: 'test@example.com',
    });

    expect(res.status).toBe(200);
    expect(res.body.loginMethods).toEqual(['passkey', 'magic_link']);
  });

  it('returns administrator-enabled OTP login methods', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue(null);

    (signEphemeralToken as any).mockResolvedValue('token');

    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      login_methods: ['email_otp', 'phone_otp'],
      passkey_login_fallback_enabled: true,
    });

    const res = await request(app).post('/login').send({
      identifier: 'test@example.com',
      passkeyAvailable: true,
    });

    expect(res.status).toBe(200);
    expect(res.body.loginMethods).toEqual(['email_otp', 'phone_otp']);
  });

  it('hides fallback methods when passkey fallback is disabled and passkey is available', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});

    (signEphemeralToken as any).mockResolvedValue('token');

    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      login_methods: ['passkey', 'magic_link', 'email_otp', 'phone_otp'],
      passkey_login_fallback_enabled: false,
    });

    const res = await request(app).post('/login').send({
      identifier: 'test@example.com',
      passkeyAvailable: true,
    });

    expect(res.status).toBe(200);
    expect(res.body.loginMethods).toEqual(['passkey']);
  });

  it('resolves a user by phone identifier', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const res = await request(app).post('/login').send({ identifier: '+14155552671' });

    expect(res.status).toBe(200);
    expect(res.body.identifierType).toBe('phone');
    expect(User.findOne).toHaveBeenCalledWith({
      where: { phone: expect.any(String), phoneVerified: true },
    });
  });

  it('reports a server error when the email lookup throws', async () => {
    (User.findOne as any).mockRejectedValue(new Error('db down'));

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Server error');
  });

  it('reports a server error when the ephemeral token cannot be signed', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});
    (signEphemeralToken as any).mockResolvedValue(null);
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    // A decoy cannot be signed either, so this is a fault rather than an answer about
    // the account, and both paths reach it identically.
    expect(res.status).toBe(500);
    expect(res.body).toEqual({ error: 'Server error' });
  });

  it('returns 500 when the post-identifier flow throws', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (signEphemeralToken as any).mockResolvedValue('token');
    (Credential.findOne as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Server error');
  });

  it('returns 500 when the post-identifier flow throws a non-error', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (signEphemeralToken as any).mockResolvedValue('token');
    (Credential.findOne as any).mockRejectedValue('boom');

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Server error');
  });

  it('reports a server error when the phone lookup throws, matching the email branch', async () => {
    (User.findOne as any).mockRejectedValue(new Error('db down'));

    const res = await request(app).post('/login').send({ identifier: '+14155552671' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Server error');
  });

  it('answers identically for unknown, unverified, no-method and usable identifiers', async () => {
    // One policy for every probe. A caller cannot change the deployment's login methods
    // between requests, so varying them here would compare two different servers rather
    // than two different accounts.
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: false,
    });
    (signEphemeralToken as any).mockResolvedValue('token');

    const responses: request.Response[] = [];

    // Unknown identifier.
    (User.findOne as any).mockResolvedValue(null);
    responses.push(await request(app).post('/login').send({ identifier: 'nobody@example.com' }));

    // Known but unverified.
    (User.findOne as any).mockResolvedValue(buildUser({ verified: false }));
    responses.push(
      await request(app).post('/login').send({ identifier: 'unverified@example.com' }),
    );

    // Verified, but no credential under a passkey-only policy, so no continuation method.
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue(null);
    responses.push(await request(app).post('/login').send({ identifier: 'nomethods@example.com' }));

    // Verified, with a passkey. The one case that is a real sign-in.
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});
    responses.push(await request(app).post('/login').send({ identifier: 'real@example.com' }));

    // `sub` and `token` differ between them exactly as they differ between two real
    // accounts, so the comparison is over everything else.
    const shapes = responses.map((res) => ({
      status: res.status,
      keys: Object.keys(res.body).sort(),
      identifierType: res.body.identifierType,
      loginMethods: res.body.loginMethods,
      ttl: res.body.ttl,
    }));

    expect(shapes[0].status).toBe(200);
    expect(shapes[0].ttl).toBe(EPHEMERAL_TOKEN_TTL_SECONDS);
    expect(shapes[1]).toEqual(shapes[0]);
    expect(shapes[2]).toEqual(shapes[0]);
    expect(shapes[3]).toEqual(shapes[0]);
  });

  it('never offers a decoy an empty method list', async () => {
    // A real account with no permitted method is itself answered as a decoy, so an
    // empty list is something only a decoy could produce. Under a passkey-only policy
    // that would be every decoy the derived shape gave no passkey to, which puts the
    // old 401 back in a different costume.
    (User.findOne as any).mockResolvedValue(null);
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: false,
    });

    for (let i = 0; i < 25; i += 1) {
      const res = await request(app)
        .post('/login')
        .send({ identifier: `nobody${i}@example.com` });

      expect(res.body.loginMethods).toEqual(['passkey']);
    }
  });

  it('gives an unknown identifier the same decoy subject every time', async () => {
    (User.findOne as any).mockResolvedValue(null);
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const first = await request(app).post('/login').send({ identifier: 'nobody@example.com' });
    const second = await request(app).post('/login').send({ identifier: 'NOBODY@example.com' });
    const other = await request(app).post('/login').send({ identifier: 'someone@example.com' });

    // A real identifier resolves to the same row on every attempt, and to a different
    // row from anyone else's. A decoy subject that rerolled, or that collided across
    // identifiers, would be the oracle again one request later.
    expect(second.body.sub).toBe(first.body.sub);
    expect(other.body.sub).not.toBe(first.body.sub);
    expect(first.body.sub).toMatch(
      /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
    );
  });

  it('rejects login for a locked account with no passkey', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue(null);
    (AuthFailure.findAll as any).mockResolvedValue(
      Array.from({ length: 10 }, () => ({ occurredAt: new Date() })),
    );
    (getSystemConfig as any).mockResolvedValue({
      lockout_policy: { enabled: true, maxFailures: 10, windowSeconds: 900, lockoutSeconds: 900 },
    });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(423);
    expect(res.body.error).toBe('account_locked');
    expect(res.body.retryAfterSeconds).toBeGreaterThan(0);
    expect(res.body.retryAfterSeconds).toBeLessThanOrEqual(900);
  });

  it('lets a locked account with no passkey continue when it holds a recovery code', async () => {
    const { RecoveryCode } = await import('../../../src/models/recoveryCodes.js');
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue(null);
    (RecoveryCode.count as any).mockResolvedValueOnce(3);
    (signEphemeralToken as any).mockResolvedValue('token');
    (AuthFailure.findAll as any).mockResolvedValue(
      Array.from({ length: 10 }, () => ({ occurredAt: new Date() })),
    );
    (getSystemConfig as any).mockResolvedValue({
      login_methods: ['passkey', 'email_otp', 'magic_link'],
      passkey_login_fallback_enabled: true,
      lockout_policy: { enabled: true, maxFailures: 10, windowSeconds: 900, lockoutSeconds: 900 },
    });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    // The pre-auth token is what /recovery-codes/redeem needs; the list is the one a
    // decoy would show, so a recovery code holder is not singled out.
    expect(res.status).toBe(200);
    expect(res.body.token).toBe('token');
    expect(res.body.loginMethods).toEqual(['passkey']);
  });

  it('still answers a lock when recovery codes are turned off', async () => {
    const { RecoveryCode } = await import('../../../src/models/recoveryCodes.js');
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue(null);
    (RecoveryCode.count as any).mockResolvedValue(3);
    (AuthFailure.findAll as any).mockResolvedValue(
      Array.from({ length: 10 }, () => ({ occurredAt: new Date() })),
    );
    (getSystemConfig as any).mockResolvedValue({
      recovery_codes: { enabled: false, requireAtEnrollment: false },
      lockout_policy: { enabled: true, maxFailures: 10, windowSeconds: 900, lockoutSeconds: 900 },
    });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    (RecoveryCode.count as any).mockResolvedValue(0);
    expect(res.status).toBe(423);
  });

  it('lets a locked account continue with its passkey only', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({ id: 'cred-1' });
    (signEphemeralToken as any).mockResolvedValue('token');
    (AuthFailure.findAll as any).mockResolvedValue(
      Array.from({ length: 10 }, () => ({ occurredAt: new Date() })),
    );
    (getSystemConfig as any).mockResolvedValue({
      login_methods: ['passkey', 'email_otp', 'magic_link'],
      passkey_login_fallback_enabled: true,
      lockout_policy: { enabled: true, maxFailures: 10, windowSeconds: 900, lockoutSeconds: 900 },
    });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(200);
    expect(res.body.loginMethods).toEqual(['passkey']);
  });

  it('answers the pre-auth token lifetime as ttl, not the access token lifetime', async () => {
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '30m' });

    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});
    const real = await request(app).post('/login').send({ identifier: 'real@example.com' });

    (User.findOne as any).mockResolvedValue(null);
    const decoy = await request(app).post('/login').send({ identifier: 'nobody@example.com' });

    expect(real.status).toBe(200);
    expect(real.body.ttl).toBe(EPHEMERAL_TOKEN_TTL_SECONDS);
    expect(decoy.status).toBe(200);
    expect(decoy.body.ttl).toBe(EPHEMERAL_TOKEN_TTL_SECONDS);
  });

  it('answers the same ttl when no access token TTL is configured', async () => {
    (User.findOne as any).mockResolvedValue(buildUser({ verified: true }));
    (Credential.findOne as any).mockResolvedValue({});
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({});

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(200);
    expect(res.body.ttl).toBe(EPHEMERAL_TOKEN_TTL_SECONDS);
  });

  it('starts an attempt: the login_success row and the token carry the same id', async () => {
    const user = buildUser({ verified: true });

    (User.findOne as any).mockResolvedValue(user);
    (Credential.findOne as any).mockResolvedValue({});
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const res = await request(app).post('/login').send({ identifier: 'test@example.com' });

    expect(res.status).toBe(200);

    const [subject, attemptId] = (signEphemeralToken as any).mock.calls[0];

    expect(subject).toBe(user.id);
    expect(attemptId).toEqual(expect.any(String));
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: user.id,
        attemptId,
        subjectEmail: user.email,
        type: 'login_success',
      }),
    );
  });

  it('gives a decoy its own attempt id, so its continuation reads as one probe', async () => {
    (User.findOne as any).mockResolvedValue(null);
    (signEphemeralToken as any).mockResolvedValue('token');
    (getSystemConfig as any).mockResolvedValue({ access_token_ttl: '15m' });

    const res = await request(app).post('/login').send({ identifier: 'nobody@example.com' });

    expect(res.status).toBe(200);

    const [, attemptId] = (signEphemeralToken as any).mock.calls[0];

    expect(attemptId).toEqual(expect.any(String));
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'login_failed',
        attemptId,
        metadata: expect.objectContaining({
          decoy: true,
          lookupRef: lookupRefFor('nobody@example.com', 'email'),
        }),
      }),
    );
    // Nothing is known about the subject of a decoy.
    expect(AuthEventService.log).not.toHaveBeenCalledWith(
      expect.objectContaining({ subjectEmail: expect.any(String) }),
    );
  });
});

describe('GET /logout', () => {
  // Removed after its deprecation. A logout that a link or a prefetch could trigger was
  // never a good shape, and every first-party client already used DELETE.
  it('is no longer served', async () => {
    const res = await request(app).get('/logout');

    expect(res.status).toBe(404);
    expect(hardRevokeSession).not.toHaveBeenCalled();
  });
});

describe('DELETE /logout', () => {
  it('logs out only the current session', async () => {
    const session = { id: 'session-1', userId: 'user-1' };
    (Session.findOne as any).mockResolvedValue(session);

    const res = await request(app).delete('/logout');

    expect(res.status).toBe(200);
    expect(res.body.message).toBe('Success');
    expect(Session.findOne).toHaveBeenCalledWith({
      where: { id: 'session-1', userId: expect.any(String), revokedAt: null },
    });
    expect(hardRevokeSession).toHaveBeenCalledWith(session, 'user_logout');
  });

  it('succeeds without revoking when no active session is found', async () => {
    (Session.findOne as any).mockResolvedValue(null);

    const res = await request(app).delete('/logout');

    expect(res.status).toBe(200);
    expect(res.body.message).toBe('Success');
    expect(hardRevokeSession).not.toHaveBeenCalled();
  });

  it('still succeeds when the current session lookup throws', async () => {
    (Session.findOne as any).mockRejectedValue(new Error('db down'));

    const res = await request(app).delete('/logout');

    expect(res.status).toBe(200);
    expect(res.body.message).toBe('Success');
    expect(hardRevokeSession).not.toHaveBeenCalled();
  });

  it('rejects logout when the access token carries no session id', async () => {
    const res = buildRes();

    await logoutCurrentSession(buildReq({ user: { id: 'user-1' }, sessionId: undefined }), res);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'unauthorized' });
    expect(hardRevokeSession).not.toHaveBeenCalled();
  });
});

describe('DELETE /logout/all', () => {
  it('logs out all user sessions in one update and records the cutoff', async () => {
    (Session.update as any).mockResolvedValue([2]);

    const res = await request(app).delete('/logout/all');

    expect(res.status).toBe(200);
    expect(res.body.message).toBe('Success');
    expect(Session.update).toHaveBeenCalledWith(
      { revokedAt: expect.any(Date), revokedReason: 'user_logout_all' },
      { where: { userId: expect.any(String), revokedAt: null } },
    );
    expect(User.update).toHaveBeenCalledWith(
      { sessionsRevokedBefore: expect.any(Date) },
      { where: { id: expect.any(String) } },
    );
    expect(Session.findAll).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'logout_success',
        metadata: { scope: 'all_sessions', revokedSessions: 2 },
      }),
    );
  });

  it('still succeeds when revoking all sessions throws', async () => {
    (Session.update as any).mockRejectedValue(new Error('db down'));

    const res = await request(app).delete('/logout/all');

    expect(res.status).toBe(200);
    expect(res.body.message).toBe('Success');
  });
});

describe('POST /refresh', () => {
  it('rejects missing token', async () => {
    const res = await request(app).post('/refresh');

    expect(res.status).toBe(401);
  });

  it('rejects invalid session', async () => {
    (findRefreshSessionByToken as any).mockResolvedValue(null);

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
  });

  it('refreshes session successfully', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);

    (User.findOne as any).mockResolvedValue(buildUser());

    (Session.create as any).mockResolvedValue({ id: 'new-session' });

    (signAccessToken as any).mockResolvedValue('access');
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');

    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
    });

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(200);
    // A token response must never be stored by a cache between the adapter and the API.
    expect(res.headers['cache-control']).toBe('no-store');
    expect(signAccessToken).toHaveBeenCalledWith(
      'new-session',
      expect.any(String),
      expect.any(Array),
      null,
      { recovery: false, authorization: { permissions: [] }, customClaims: {} },
    );
    expect(Session.create).toHaveBeenCalledWith(
      expect.objectContaining({
        refreshTokenLookup: 'refresh-lookup',
        authMethods: [],
        authTime: null,
      }),
    );
    expect(res.body.refreshToken).toBe('refresh');
  });

  it('stops issuing organization claims once the member has been removed', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      organizationId: '2c0d53c2-a541-452b-b71b-54c7f15e5877',
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);
    (User.findOne as any).mockResolvedValue(buildUser());
    (Session.create as any).mockResolvedValue({ id: 'new-session' });
    (OrganizationMembership.findOne as any).mockResolvedValue(null);
    (signAccessToken as any).mockResolvedValue('access');
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
    });

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(200);
    expect(res.body.organizationId).toBeNull();
    expect((signAccessToken as any).mock.calls.at(-1)[3]).toBeNull();
    expect(Session.update).toHaveBeenCalledWith(
      { organizationId: null, hookClaims: null },
      expect.objectContaining({ where: { id: 'new-session' } }),
    );
  });

  describe('of an exchanged session', () => {
    const child = () => ({
      id: 'child-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      parentSessionId: 'parent-1',
      exchangeClientId: 'cli',
      exchangeGrantType: 'authorization_code',
      chainStartedAt: new Date(),
      save: vi.fn(),
    });

    beforeEach(() => {
      (User.findOne as any).mockResolvedValue(buildUser());
      (Session.create as any).mockResolvedValue({ id: 'new-session' });
      (claimSessionRotation as any).mockResolvedValue(true);
      (signAccessToken as any).mockResolvedValue('access');
      (generateRefreshToken as any).mockReturnValue('refresh');
      (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
      (getSystemConfig as any).mockResolvedValue({
        access_token_ttl: '15m',
        refresh_token_ttl: '1h',
        session_idle_ttl: '8h',
      });
      vi.mocked(recordProviderActivity).mockResolvedValue(undefined);
    });

    it('refuses and ends it once its parent has ended', async () => {
      const session = child();
      (findRefreshSessionByToken as any).mockResolvedValue(session);
      vi.mocked(resolveCurrentSession).mockResolvedValue(null);

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(401);
      expect(res.body.error).toBe('invalid_refresh_token');
      expect(hardRevokeSession).toHaveBeenCalledWith(session, 'parent_session_ended');
      expect(Session.create).not.toHaveBeenCalled();
    });

    it('keeps the link, stays inside the parent, and records activity on it', async () => {
      const parentExpiry = new Date(Date.now() + 10 * 60_000);
      (findRefreshSessionByToken as any).mockResolvedValue(child());
      vi.mocked(resolveCurrentSession).mockResolvedValue({
        id: 'parent-now',
        expiresAt: parentExpiry,
      } as never);

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(200);
      expect(Session.create).toHaveBeenCalledWith(
        expect.objectContaining({
          parentSessionId: 'parent-1',
          exchangeClientId: 'cli',
          exchangeGrantType: 'authorization_code',
          expiresAt: parentExpiry,
          idleExpiresAt: parentExpiry,
        }),
      );
      expect(recordProviderActivity).toHaveBeenCalledWith('parent-now');
    });

    it('still answers when the activity cannot be recorded', async () => {
      (findRefreshSessionByToken as any).mockResolvedValue(child());
      vi.mocked(resolveCurrentSession).mockResolvedValue({
        id: 'parent-now',
        expiresAt: new Date(Date.now() + 10 * 60_000),
      } as never);
      vi.mocked(recordProviderActivity).mockRejectedValue(new Error('down'));

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(200);
    });
  });

  it('carries the sign-in auth context to the rotated session', async () => {
    const authTime = new Date('2026-10-30T12:00:00.000Z');
    const authMethods = [{ method: 'passkey', at: authTime.toISOString(), deviceBound: true }];

    (findRefreshSessionByToken as any).mockResolvedValue({
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      authMethods,
      authTime,
      save: vi.fn(),
    });
    (User.findOne as any).mockResolvedValue(buildUser());
    (Session.create as any).mockResolvedValue({ id: 'new-session' });
    (signAccessToken as any).mockResolvedValue('access');
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
    });

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(200);
    expect(Session.create).toHaveBeenCalledWith(expect.objectContaining({ authMethods, authTime }));
  });

  // Two refreshes carrying the same token both pass the reuse check, because the check and
  // the link are separate statements. Only one rotation may complete, and the one that
  // does not is the same event the reuse check answers 401 to.
  it('refuses the rotation that lost the race and revokes what it made', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      save: vi.fn(),
      reload: vi.fn(async function (this: { replacedBySessionId: string | null }) {
        this.replacedBySessionId = 'winning-session';
      }),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);
    (User.findOne as any).mockResolvedValue(buildUser());
    (Session.create as any).mockResolvedValue({ id: 'losing-session' });
    (claimSessionRotation as any).mockResolvedValue(false);
    (signAccessToken as any).mockResolvedValue('access');
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
    });

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('refresh_token_reused');
    expect(res.body.refreshToken).toBeUndefined();

    // The replacement this request created is reachable from nothing, so it does not get
    // to outlive the request that made it.
    expect(hardRevokeSession).toHaveBeenCalledWith({ id: 'losing-session' }, 'rotation_race_lost');

    // Reloaded first, or the chain walk stops at the old session and leaves the winner's
    // session live, which is the whole defect.
    expect(session.reload).toHaveBeenCalled();
    expect(revokeSessionChain).toHaveBeenCalledWith(session);
    expect(session.replacedBySessionId).toBe('winning-session');
  });

  it('rejects a jwt-shaped bearer token with no session', async () => {
    (findRefreshSessionByToken as any).mockResolvedValue(null);

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer aaa.bbb.ccc');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_refresh_token');
  });

  // Revoked but never rotated is a session that ended, not a token presented twice.
  it('refuses a revoked session that never rotated without treating it as reuse', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: new Date(),
      userId: 'user-1',
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_refresh_token');
    expect(revokeSessionChain).not.toHaveBeenCalled();
  });

  it('detects refresh token reuse and revokes the chain', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: 'session-2',
      revokedAt: null,
      userId: 'user-1',
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('refresh_token_reused');
    expect(revokeSessionChain).toHaveBeenCalledWith(session);
  });

  // The rotated row's idle window passing used to hide it from the lookup, which answered
  // a plain 401 and left the chain live (#593).
  it('treats a rotated token as reuse after its idle window and revokes the chain', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: 'session-2',
      revokedAt: null,
      userId: 'user-1',
      expiresAt: new Date(Date.now() + 3_600_000),
      idleExpiresAt: new Date(Date.now() - 1_000),
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(replayRefreshRotation).toHaveBeenCalledWith(session, 'refresh-token');
    expect(res.status).toBe(401);
    expect(res.body.error).toBe('refresh_token_reused');
    expect(revokeSessionChain).toHaveBeenCalledWith(session);
  });

  describe('within the replay window', () => {
    const successor = () => ({
      id: 'session-2',
      userId: 'user-1',
      organizationId: null,
      recovery: false,
      hookClaims: null,
      expiresAt: new Date(Date.now() + 3_600_000),
    });

    beforeEach(() => {
      (signAccessToken as any).mockResolvedValue('access-for-successor');
      (getSystemConfig as any).mockResolvedValue({
        access_token_ttl: '15m',
        refresh_token_ttl: '1h',
        session_idle_ttl: '8h',
      });
    });

    // Two adapter instances refreshing the same token: the second gets the successor the
    // first already made, not a parallel chain and not a sign-out (#598).
    it('answers the rotated token with the same successor', async () => {
      const session = {
        id: 'session-1',
        replacedBySessionId: 'session-2',
        revokedAt: null,
        userId: 'user-1',
        save: vi.fn(),
      };
      (findRefreshSessionByToken as any).mockResolvedValue(session);
      (replayRefreshRotation as any).mockResolvedValue({
        successor: successor(),
        user: buildUser({ id: 'user-1' }),
        refreshToken: 'successor-refresh-token',
      });

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(200);
      expect(res.body.refreshToken).toBe('successor-refresh-token');
      expect(res.body.sessionId).toBe('session-2');
      expect(res.body.token).toBe('access-for-successor');
      expect(res.body.refreshTtl).toBeGreaterThan(3_590);
      expect((signAccessToken as any).mock.calls.at(-1)[0]).toBe('session-2');
      expect(Session.create).not.toHaveBeenCalled();
      expect(revokeSessionChain).not.toHaveBeenCalled();
      expect(AuthEventService.log).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'refresh_token_success',
          sessionId: 'session-2',
          metadata: { replayOf: 'session-1' },
        }),
      );
    });

    it('answers the rotation that lost the race with the winner’s successor', async () => {
      const session = {
        id: 'session-1',
        replacedBySessionId: null as string | null,
        revokedAt: null,
        userId: 'user-1',
        infraId: 'app',
        mode: 'server',
        userAgent: 'agent',
        save: vi.fn(),
        reload: vi.fn(async function (this: { replacedBySessionId: string | null }) {
          this.replacedBySessionId = 'session-2';
        }),
      };
      (findRefreshSessionByToken as any).mockResolvedValue(session);
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1' }));
      (Session.create as any).mockResolvedValue({ id: 'losing-session' });
      (claimSessionRotation as any).mockResolvedValue(false);
      (generateRefreshToken as any).mockReturnValue('losing-refresh-token');
      (createRefreshTokenLookup as any).mockReturnValue('losing-lookup');
      (replayRefreshRotation as any).mockResolvedValue({
        successor: successor(),
        user: buildUser({ id: 'user-1' }),
        refreshToken: 'successor-refresh-token',
      });

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(200);
      expect(res.body.refreshToken).toBe('successor-refresh-token');
      expect(res.body.sessionId).toBe('session-2');
      expect(hardRevokeSession).toHaveBeenCalledWith(
        { id: 'losing-session' },
        'rotation_race_lost',
      );
      expect(session.reload).toHaveBeenCalled();
      expect(replayRefreshRotation).toHaveBeenCalledWith(session, 'refresh-token');
      expect(revokeSessionChain).not.toHaveBeenCalled();
    });

    it('answers 500 when the access token for the successor cannot be signed', async () => {
      (findRefreshSessionByToken as any).mockResolvedValue({
        id: 'session-1',
        replacedBySessionId: 'session-2',
        revokedAt: null,
        userId: 'user-1',
      });
      (replayRefreshRotation as any).mockResolvedValue({
        successor: successor(),
        user: buildUser({ id: 'user-1' }),
        refreshToken: 'successor-refresh-token',
      });
      (signAccessToken as any).mockResolvedValue(null);

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(500);
    });
  });

  describe('sealing the successor for the replay window', () => {
    function rotatable() {
      (findRefreshSessionByToken as any).mockResolvedValue({
        id: 'session-1',
        replacedBySessionId: null,
        revokedAt: null,
        userId: 'user-1',
        save: vi.fn(),
      });
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1' }));
      (Session.create as any).mockResolvedValue({ id: 'session-2' });
      (signAccessToken as any).mockResolvedValue('access');
      (generateRefreshToken as any).mockReturnValue('successor-refresh-token');
      (createRefreshTokenLookup as any).mockReturnValue('successor-lookup');
      (getSystemConfig as any).mockResolvedValue({
        access_token_ttl: '15m',
        refresh_token_ttl: '1h',
        session_idle_ttl: '8h',
      });
    }

    it('writes the sealed successor token with the rotation link', async () => {
      rotatable();

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(200);
      const [, successorId, replay] = (claimSessionRotation as any).mock.calls[0];
      expect(successorId).toBe('session-2');
      expect(replay.rotatedAt).toBeInstanceOf(Date);
      expect(replay.replayTokenCiphertext).toMatch(/^v1\./);
      expect(replay.replayTokenCiphertext).not.toContain('successor-refresh-token');
    });

    it('seals nothing while the window is disabled', async () => {
      vi.stubEnv('REFRESH_REPLAY_WINDOW_SECONDS', '0');
      rotatable();

      await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect((claimSessionRotation as any).mock.calls[0][2].replayTokenCiphertext).toBeNull();
    });
  });

  it('revokes the session when the refresh user no longer exists', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);
    (User.findOne as any).mockResolvedValue(null);

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_session');
    expect(hardRevokeSession).toHaveBeenCalledWith(session, 'user_not_found');
  });

  it('returns 500 when a new access token cannot be signed', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      organizationId: undefined,
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);
    (User.findOne as any).mockResolvedValue(buildUser());
    (Session.create as any).mockResolvedValue({ id: 'new-session' });
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (signAccessToken as any).mockResolvedValue(null);
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
    });

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to refresh session');
  });

  it('refreshes with default TTLs when none are configured', async () => {
    const session = {
      id: 'session-1',
      replacedBySessionId: null,
      revokedAt: null,
      userId: 'user-1',
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      organizationId: undefined,
      save: vi.fn(),
    };

    (findRefreshSessionByToken as any).mockResolvedValue(session);
    (User.findOne as any).mockResolvedValue(buildUser());
    (Session.create as any).mockResolvedValue({ id: 'new-session' });
    (signAccessToken as any).mockResolvedValue('access');
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (getSystemConfig as any).mockResolvedValue({});

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(200);
    expect(res.body.ttl).toBe(900);
    expect(res.body.refreshTtl).toBe(86400);
  });
});

describe('POST /refresh racing DELETE /logout/all', () => {
  type Row = {
    id: string;
    userId: string;
    infraId: string;
    mode: 'server';
    userAgent: string;
    organizationId: string | null;
    chainStartedAt: Date;
    createdAt: Date;
    revokedAt: Date | null;
    revokedReason: string | null;
    replacedBySessionId: string | null;
    save: () => Promise<void>;
    reload: () => Promise<void>;
  };

  const owner = buildUser();
  let rows: Row[];
  let cutoff: Date | null;

  function row(id: string, createdAt: Date): Row {
    return {
      id,
      userId: owner.id,
      infraId: 'app',
      mode: 'server',
      userAgent: 'agent',
      organizationId: null,
      chainStartedAt: createdAt,
      createdAt,
      revokedAt: null,
      revokedReason: null,
      replacedBySessionId: null,
      save: async () => {},
      reload: async () => {},
    };
  }

  const liveRows = () => rows.filter((candidate) => candidate.revokedAt === null);

  // A store the handlers share, so the revoke-all runs against the rows the refresh is
  // writing, at the point in the rotation each case names.
  function installStore(raceAt: 'before_replacement' | 'after_claim') {
    rows = [row('session-old', new Date(Date.now() - 60_000))];
    cutoff = null;

    const revokeAll = async () => {
      const res = await request(app).delete('/logout/all');
      expect(res.status).toBe(200);
    };
    const matches = (candidate: Row, where: Record<string, unknown>) =>
      candidate.userId === where.userId && candidate.revokedAt === where.revokedAt;

    (findRefreshSessionByToken as any).mockImplementation(async () => rows[0]);
    (User.findOne as any).mockImplementation(async () => ({
      ...owner,
      sessionsRevokedBefore: cutoff,
    }));
    (User.update as any).mockImplementation(async (values: any) => {
      cutoff = values.sessionsRevokedBefore;
      return [1];
    });
    (Session.findAll as any).mockImplementation(async ({ where }: any) =>
      rows.filter((candidate) => matches(candidate, where)),
    );
    (Session.update as any).mockImplementation(async (values: any, { where }: any) => {
      const hit = rows.filter((candidate) => matches(candidate, where));
      hit.forEach((candidate) => Object.assign(candidate, values));
      return [hit.length];
    });
    (Session.create as any).mockImplementation(async () => {
      if (raceAt === 'before_replacement') await revokeAll();
      const created = row('session-new', new Date());
      rows.push(created);
      return created;
    });
    (claimSessionRotation as any).mockImplementation(async (session: Row, replacement: string) => {
      if (session.replacedBySessionId || session.revokedAt) return false;
      session.replacedBySessionId = replacement;
      if (raceAt === 'after_claim') await revokeAll();
      return true;
    });
    (hardRevokeSession as any).mockImplementation(async (session: Row, reason: string) => {
      session.revokedAt = new Date();
      session.revokedReason = reason;
    });
    (revokeSessionChain as any).mockImplementation(async (session: Row) => {
      let current: Row | undefined = session;
      while (current) {
        current.revokedAt ??= new Date();
        const next: string | null = current.replacedBySessionId;
        current = rows.find((candidate) => candidate.id === next);
      }
    });
    (signAccessToken as any).mockResolvedValue('access');
    (generateRefreshToken as any).mockReturnValue('refresh');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (getSystemConfig as any).mockResolvedValue({
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
    });
  }

  it.each(['before_replacement', 'after_claim'] as const)(
    'leaves no live session when the revoke lands %s',
    async (raceAt) => {
      installStore(raceAt);

      const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

      expect(res.status).toBe(401);
      expect(res.body.refreshToken).toBeUndefined();
      expect(rows).toHaveLength(2);
      expect(liveRows()).toEqual([]);
    },
  );

  it('refuses a session the revoke-all missed, by its cutoff', async () => {
    installStore('after_claim');
    cutoff = new Date();

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('invalid_refresh_token');
    expect(Session.create).not.toHaveBeenCalled();
    expect(hardRevokeSession).toHaveBeenCalledWith(rows[0], 'sessions_revoked');
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'refresh_token_failed',
        metadata: expect.objectContaining({ refusal: 'sessions_revoked' }),
      }),
    );
  });

  it('refuses the rotation when the owner is gone by the time it completes', async () => {
    installStore('before_replacement');
    (Session.create as any).mockImplementation(async () => {
      const created = row('session-new', new Date());
      rows.push(created);
      (User.findOne as any).mockResolvedValue(null);
      return created;
    });

    const res = await request(app).post('/refresh').set('Authorization', 'Bearer refresh-token');

    expect(res.status).toBe(401);
    expect(hardRevokeSession).toHaveBeenCalledWith(rows[1], 'sessions_revoked');
  });
});
