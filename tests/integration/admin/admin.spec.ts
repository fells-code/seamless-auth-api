import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Application } from 'express';
import { Op, UniqueConstraintError } from 'sequelize';

import { createApp } from '../../../src/app';
import { Credential } from '../../../src/models/credentials.js';
import { User } from '../../../src/models/users.js';
import { buildUser, testGuid } from '../../factories/userFactory';
import { AuthEvent } from '../../../src/models/authEvents.js';
import { streamAuthEventExport } from '../../../src/services/auditExport.js';
import { verifyAuthEventChain } from '../../../src/services/auditIntegrity.js';
import { AuthEventService } from '../../../src/services/authEventService.js';
import { Session } from '../../../src/models/sessions.js';
import { TotpCredential } from '../../../src/models/totpCredentials.js';
import { hardRevokeSession, revokeSessionChain } from '../../../src/services/sessionService.js';
import {
  createUser,
  getAuthEvents,
  recoverUserForDeviceReplacement,
  updateUser,
} from '../../../src/controllers/admin.js';
import { buildCredential } from '../../factories/credentialFactory.js';
import { buildFreshStepUpSession, buildSession } from '../../factories/sessionFactory.js';
import { getSystemConfig } from '../../../src/config/getSystemConfig.js';
import { buildSystemConfig } from '../../factories/systemConfigFactory.js';

let app: Application;

beforeAll(async () => {
  app = await createApp();
});

beforeEach(() => {
  vi.clearAllMocks();
  (Session.findOne as any).mockResolvedValue(buildFreshStepUpSession());
});

describe('GET /admin/users', () => {
  it('returns users list', async () => {
    (User.findAll as any).mockResolvedValue([buildUser()]);
    (User.count as any).mockResolvedValue(1);

    const res = await request(app).get('/admin/users');

    expect(res.status).toBe(200);
    expect(res.body.users).toHaveLength(1);
    expect(res.body.total).toBe(1);
    expect(JSON.stringify(res.body)).not.toContain('challenge');
    expect(res.body.appliedFilters).toEqual([]);
  });

  it('names the filters it applied and leaves out the ones it does not know', async () => {
    (User.findAll as any).mockResolvedValue([]);
    (User.count as any).mockResolvedValue(0);

    const res = await request(app).get(
      '/admin/users?limit=100&role=admin&verified=false&sort=lastLogin&order=desc&unknown=1',
    );

    expect(res.status).toBe(200);
    expect(res.body.appliedFilters.sort()).toEqual(['role', 'sort', 'verified']);
    expect(User.findAll).toHaveBeenCalledWith(
      expect.objectContaining({
        limit: 100,
        order: [
          ['lastLogin', 'DESC NULLS LAST'],
          ['id', 'ASC'],
        ],
      }),
    );
  });

  it.each(['sort=phone', 'order=up', 'signedInSince=yesterday', 'verified=maybe', 'limit=101'])(
    'refuses %s',
    async (query) => {
      const res = await request(app).get(`/admin/users?${query}`);

      expect(res.status).toBe(400);
    },
  );
});

describe('DELETE /admin/users', () => {
  it('deletes user', async () => {
    (User.findOne as any).mockResolvedValue(buildUser());

    const res = await request(app).delete('/admin/users').send({ userId: 'user-1' });

    expect(res.status).toBe(200);
  });

  it('refuses to delete the last admin', async () => {
    const target = buildUser({ roles: ['admin:write'] });
    (User.findOne as any).mockResolvedValue(target);
    (User.findAll as any).mockResolvedValue([]);

    const res = await request(app).delete('/admin/users').send({ userId: 'user-1' });

    expect(res.status).toBe(409);
    expect(res.body.error).toBe('last_admin');
    expect(target.destroy).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'admin_last_admin_change_refused',
        metadata: { action: 'delete' },
      }),
    );
  });

  it('deletes an admin when another admin remains', async () => {
    const target = buildUser({ roles: ['admin'] });
    (User.findOne as any).mockResolvedValue(target);
    (User.findAll as any).mockResolvedValue([{ id: 'other', roles: ['admin:write'] }]);

    const res = await request(app).delete('/admin/users').send({ userId: 'user-1' });

    expect(res.status).toBe(200);
    expect(target.destroy).toHaveBeenCalled();
  });

  it('returns 404 if no userId', async () => {
    const res = await request(app).delete('/admin/users').send({});

    expect(res.status).toBe(404);
  });

  // Express 5 leaves req.body undefined when nothing was parsed, so a request with no
  // body at all must not be read as if it were an object.
  it('returns 404 when the request carries no body', async () => {
    const res = await request(app).delete('/admin/users');

    expect(res.status).toBe(404);
    expect(res.body).toEqual({ error: 'User not found.' });
  });
});

describe('GET /admin/users/:userId', () => {
  it('returns user detail', async () => {
    (User.findByPk as any).mockResolvedValue(
      buildUser({
        emailVerificationToken: 'email-token',
        phoneVerificationToken: 'phone-token',
      }),
    );
    (Session.findAll as any).mockResolvedValue([
      buildSession({
        refreshTokenLookup: 'lookup-fingerprint',
        refreshTokenLookup: 'refresh-lookup',
        idleExpiresAt: new Date(),
      }),
    ]);
    (Credential.findAll as any).mockResolvedValue([
      buildCredential({
        publicKey: 'public-key',
      }),
    ]);
    (AuthEvent.findAll as any).mockResolvedValue([]);

    const res = await request(app).get(`/admin/users/${testGuid}`);

    expect(res.status).toBe(200);
    expect(res.body.user).toBeDefined();
    expect(res.body.sessions).toHaveLength(1);
    expect(res.body.credentials).toHaveLength(1);
    expect(JSON.stringify(res.body)).not.toContain('emailVerificationToken');
    expect(JSON.stringify(res.body)).not.toContain('phoneVerificationToken');
    expect(JSON.stringify(res.body)).not.toContain('refreshTokenLookup');
    expect(JSON.stringify(res.body)).not.toContain('refreshTokenLookup');
    expect(JSON.stringify(res.body)).not.toContain('publicKey');
  });

  it('returns 404 if user missing', async () => {
    (User.findByPk as any).mockResolvedValue(null);

    const res = await request(app).get('/admin/users/user-1');

    expect(res.status).toBe(404);
  });
});

describe('GET /admin/users/:userId/anomalies', () => {
  it('returns anomalies', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);

    const res = await request(app).get('/admin/users/user-1/anomalies');

    expect(res.status).toBe(200);
    expect(res.body).toHaveProperty('suspiciousEvents');
  });
});

describe('GET /admin/sessions', () => {
  it('returns all sessions', async () => {
    (Session.findAll as any).mockResolvedValue([]);
    (Session.count as any).mockResolvedValue(0);

    const res = await request(app).get('/admin/sessions');

    expect(res.status).toBe(200);
    expect(res.body.sessions).toEqual([]);
    expect(Session.findAll).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          revokedAt: null,
          replacedBySessionId: null,
        }),
      }),
    );
    expect(Session.count).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          revokedAt: null,
          replacedBySessionId: null,
        }),
      }),
    );
  });
});

describe('GET /admin/sessions/:userId', () => {
  it('returns user sessions', async () => {
    (Session.findAll as any).mockResolvedValue([buildSession()]);

    const res = await request(app).get(`/admin/sessions/${testGuid}`);

    expect(res.status).toBe(200);
    expect(res.body.sessions).toHaveLength(1);
    expect(Session.findAll).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({
          userId: testGuid,
          revokedAt: null,
          replacedBySessionId: null,
        }),
      }),
    );
  });
});

describe('DELETE /admin/sessions/by-id/:id', () => {
  it('revokes a single admin-managed session', async () => {
    const session = buildSession({ id: 'session-to-revoke', userId: testGuid });
    (Session.findOne as any)
      .mockResolvedValueOnce(buildFreshStepUpSession())
      .mockResolvedValueOnce(session);

    const res = await request(app).delete('/admin/sessions/by-id/session-to-revoke');

    expect(res.status).toBe(200);
    expect(revokeSessionChain).toHaveBeenCalledWith(session, 'admin_revoke');
  });

  it('returns 404 when a single admin-managed session is missing', async () => {
    (Session.findOne as any)
      .mockResolvedValueOnce(buildFreshStepUpSession())
      .mockResolvedValueOnce(null);

    const res = await request(app).delete('/admin/sessions/by-id/missing-session');

    expect(res.status).toBe(404);
  });
});

describe('DELETE /admin/sessions/:userId/revoke-all', () => {
  it('revokes all sessions in one update and records the cutoff', async () => {
    (Session.update as any).mockResolvedValue([2]);

    const res = await request(app).delete(`/admin/sessions/${testGuid}/revoke-all`);

    expect(res.status).toBe(200);
    expect(User.update).toHaveBeenCalledWith(
      { sessionsRevokedBefore: expect.any(Date) },
      { where: { id: testGuid } },
    );
    expect(Session.update).toHaveBeenCalledWith(
      { revokedAt: expect.any(Date), revokedReason: 'admin_revoke_all' },
      { where: { userId: testGuid, revokedAt: null } },
    );
    expect(Session.findAll).not.toHaveBeenCalled();
  });
});

const validProofing = { method: 'in_person', evidenceRef: 'TICKET-1042' };

describe('POST /admin/users/:userId/recovery/device-replacement', () => {
  it('revokes sessions, removes passkeys, and disables TOTP for device replacement', async () => {
    const credentials = [buildCredential({ id: 'cred-1' }), buildCredential({ id: 'cred-2' })];

    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: new Date(), stepUpMethod: 'webauthn' }),
    );
    (User.findByPk as any).mockResolvedValue(buildUser({ id: testGuid }));
    (Session.update as any).mockResolvedValue([2]);
    (Credential.findAll as any).mockResolvedValue(credentials);
    (TotpCredential.update as any).mockResolvedValue([1]);

    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({ proofing: validProofing });

    expect(res.status).toBe(200);
    expect(Session.update).toHaveBeenCalledWith(
      { revokedAt: expect.any(Date), revokedReason: 'admin_device_replacement' },
      { where: { userId: testGuid, revokedAt: null } },
    );
    expect(User.update).toHaveBeenCalledWith(
      { sessionsRevokedBefore: expect.any(Date) },
      { where: { id: testGuid } },
    );
    expect(credentials[0].destroy).toHaveBeenCalled();
    expect(credentials[1].destroy).toHaveBeenCalled();
    expect(TotpCredential.update).toHaveBeenCalledWith(
      { enabled: false },
      expect.objectContaining({
        where: expect.objectContaining({ userId: testGuid, enabled: true }),
      }),
    );
    expect(res.body).toEqual({
      userId: testGuid,
      revokedSessions: 2,
      removedCredentials: 2,
      disabledTotpCredentials: 1,
    });
  });

  it('requires a fresh step-up verification', async () => {
    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: null, stepUpMethod: null }),
    );

    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({ proofing: validProofing });

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('step_up_required');
    expect(User.findByPk).not.toHaveBeenCalled();
  });
});

describe('device replacement identity proofing', () => {
  beforeEach(() => {
    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: new Date(), stepUpMethod: 'webauthn' }),
    );
    (User.findByPk as any).mockResolvedValue(buildUser({ id: testGuid }));
    (Session.findAll as any).mockResolvedValue([]);
    (Credential.findAll as any).mockResolvedValue([]);
    (TotpCredential.update as any).mockResolvedValue([0]);
  });

  it('refuses a recovery that records no proofing', async () => {
    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({});

    expect(res.status).toBe(400);
    expect(hardRevokeSession).not.toHaveBeenCalled();
  });

  it('refuses a remote exception with no named approver', async () => {
    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({ proofing: { method: 'remote_exception', evidenceRef: 'TICKET-7' } });

    expect(res.status).toBe(400);
    expect(hardRevokeSession).not.toHaveBeenCalled();
  });

  it('accepts a remote exception once an approver is named', async () => {
    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({
        proofing: { method: 'remote_exception', evidenceRef: 'TICKET-7', approver: 'j.reyes' },
      });

    expect(res.status).toBe(200);
  });

  it('records the proofing and names the actor separately from the target', async () => {
    await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({ proofing: validProofing });

    const call = (AuthEventService.log as any).mock.calls
      .map(([arg]: [any]) => arg)
      .find((arg: any) => arg.type === 'admin_device_replacement_recovery');

    expect(call).toBeDefined();
    expect(call.metadata.proofing).toEqual({
      method: 'in_person',
      evidenceRef: 'TICKET-1042',
    });
    expect(call.actorUserId).toBeTruthy();
    expect(call.actorUserId).not.toBe(testGuid);
    expect(call.userId).toBe(testGuid);
  });

  it('distinguishes a remote exception in the audit trail', async () => {
    await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({
        proofing: { method: 'remote_exception', evidenceRef: 'TICKET-7', approver: 'j.reyes' },
      });

    const call = (AuthEventService.log as any).mock.calls
      .map(([arg]: [any]) => arg)
      .find((arg: any) => arg.type === 'admin_device_replacement_recovery');

    expect(call.metadata.proofing).toEqual({
      method: 'remote_exception',
      evidenceRef: 'TICKET-7',
      approver: 'j.reyes',
    });
  });
});

describe('admin actions are attributed', () => {
  function adminEventsOfType(type: string) {
    return (AuthEventService.log as any).mock.calls
      .map(([arg]: [any]) => arg)
      .filter((arg: any) => arg.type === type);
  }

  it('records a user deletion, naming the actor and the target', async () => {
    const user = buildUser({ id: testGuid });
    (User.findOne as any).mockResolvedValue(user);

    const res = await request(app).delete('/admin/users').send({ userId: testGuid });

    expect(res.status).toBe(200);
    expect(user.destroy).toHaveBeenCalled();

    const [event] = adminEventsOfType('user_deleted');
    expect(event).toBeDefined();
    expect(event.userId).toBe(testGuid);
    expect(event.actorUserId).toBeTruthy();
    expect(event.actorUserId).not.toBe(testGuid);
  });

  it('records a bulk session revoke', async () => {
    (Session.update as any).mockResolvedValue([2]);

    const res = await request(app).delete(`/admin/sessions/${testGuid}/revoke-all`);

    expect(res.status).toBe(200);

    const [event] = adminEventsOfType('admin_session_revoked');
    expect(event).toBeDefined();
    expect(event.userId).toBe(testGuid);
    expect(event.actorUserId).toBeTruthy();
    expect(event.metadata).toMatchObject({ revokedSessions: 2, scope: 'all' });
  });
});

vi.mock('../../../src/services/auditIntegrity.js', () => ({
  verifyAuthEventChain: vi.fn(),
}));

vi.mock('../../../src/services/auditExport.js', () => ({
  streamAuthEventExport: vi.fn(),
}));

describe('GET /admin/auth-events/export', () => {
  beforeEach(() => {
    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: new Date(), stepUpMethod: 'webauthn' }),
    );
  });

  it('streams the period as newline-delimited JSON ending with the manifest', async () => {
    (streamAuthEventExport as any).mockImplementation(async ({ write }: any) => {
      await write('{"seq":1}\n');
      await write('{"type":"manifest","count":1}\n');
    });

    const res = await request(app)
      .get('/admin/auth-events/export')
      .query({ from: '2026-01-01T00:00:00Z', to: '2026-02-01T00:00:00Z' });

    expect(res.status).toBe(200);
    expect(res.headers['content-type']).toContain('application/x-ndjson');
    expect(res.headers['content-disposition']).toMatch(/^attachment; filename="auth-events-/);
    expect(res.text).toBe('{"seq":1}\n{"type":"manifest","count":1}\n');
    expect(streamAuthEventExport).toHaveBeenCalledWith(
      expect.objectContaining({
        from: new Date('2026-01-01T00:00:00Z'),
        to: new Date('2026-02-01T00:00:00Z'),
      }),
    );
  });

  it('records the export in the audit trail', async () => {
    (streamAuthEventExport as any).mockResolvedValue(undefined);

    await request(app).get('/admin/auth-events/export');

    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'informational',
        metadata: { action: 'auth_events_exported', from: null, to: null },
      }),
    );
  });

  it('ends without a manifest when the export fails partway', async () => {
    (streamAuthEventExport as any).mockImplementation(async ({ write }: any) => {
      await write('{"seq":1}\n');
      throw new Error('connection lost');
    });

    const res = await request(app).get('/admin/auth-events/export');

    expect(res.text).toBe('{"seq":1}\n');
  });

  it('rejects a period that ends before it starts', async () => {
    const res = await request(app)
      .get('/admin/auth-events/export')
      .query({ from: '2026-02-01T00:00:00Z', to: '2026-01-01T00:00:00Z' });

    expect(res.status).toBe(400);
    expect(streamAuthEventExport).not.toHaveBeenCalled();
  });

  it('requires a fresh step-up verification', async () => {
    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: null, stepUpMethod: null }),
    );

    const res = await request(app).get('/admin/auth-events/export');

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('step_up_required');
    expect(streamAuthEventExport).not.toHaveBeenCalled();
  });
});

describe('GET /admin/auth-events/integrity', () => {
  it('returns the chain verification report', async () => {
    const report = {
      verified: false,
      checkedAt: new Date().toISOString(),
      rowsChecked: 10,
      firstSeq: 1,
      lastSeq: 10,
      anchorHash: null,
      head: { seq: 10, hash: 'a'.repeat(64) },
      headSigned: false,
      firstFailure: { seq: 4, id: 'event-4', reason: 'hash_mismatch' },
    };
    (verifyAuthEventChain as any).mockResolvedValue(report);

    const res = await request(app).get('/admin/auth-events/integrity');

    expect(res.status).toBe(200);
    expect(res.body).toEqual(report);
  });

  it('answers 500 when the check cannot run', async () => {
    (verifyAuthEventChain as any).mockRejectedValue(new Error('no such function'));

    const res = await request(app).get('/admin/auth-events/integrity');

    expect(res.status).toBe(500);
  });
});

describe('GET /admin/auth-events', () => {
  it('filters to everything that happened in one session', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);
    (AuthEvent.count as any).mockResolvedValue(0);

    const res = await request(app).get('/admin/auth-events').query({ sessionId: 'sess-7' });

    expect(res.status).toBe(200);
    expect(AuthEvent.findAll).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({ session_id: 'sess-7' }),
      }),
    );
  });

  it('filters by acting administrator', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);
    (AuthEvent.count as any).mockResolvedValue(0);

    const res = await request(app).get('/admin/auth-events').query({ actorUserId: 'admin-9' });

    expect(res.status).toBe(200);
    expect(AuthEvent.findAll).toHaveBeenCalledWith(
      expect.objectContaining({
        where: expect.objectContaining({ actor_user_id: 'admin-9' }),
      }),
    );
  });

  it('returns events', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);
    (AuthEvent.count as any).mockResolvedValue(0);

    const res = await request(app).get('/admin/auth-events');

    expect(res.status).toBe(200);
    expect(res.body.events).toEqual([]);
  });

  // The response is validated against the shared AuthEventSchema, which strips
  // what it does not declare. Before @seamless-auth/types 0.21.0 that was every
  // telemetry dimension, so the columns were written and never returned.
  it('returns the telemetry dimensions on each event', async () => {
    const now = new Date().toISOString();

    (AuthEvent.findAll as any).mockResolvedValue([
      {
        id: 'event-1',
        user_id: 'user-1',
        type: 'webauthn_login_success',
        ip_address: '203.0.113.9',
        user_agent: 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)',
        deployment_id: 'gen-42',
        device_class: 'ios',
        mail_provider: 'gmail',
        owner: false,
        attempt_id: '55555555-5555-5555-5555-555555555555',
        metadata: { reason: 'Successful login' },
        created_at: now,
        updated_at: now,
      },
    ]);
    (AuthEvent.count as any).mockResolvedValue(1);

    const res = await request(app).get('/admin/auth-events');

    expect(res.status).toBe(200);
    expect(res.body.events[0]).toMatchObject({
      deployment_id: 'gen-42',
      device_class: 'ios',
      mail_provider: 'gmail',
      owner: false,
      attempt_id: '55555555-5555-5555-5555-555555555555',
    });
  });
});

describe('GET /admin/credential-count', () => {
  it('returns count', async () => {
    (Credential.count as any).mockResolvedValue(5);

    const res = await request(app).get('/admin/credential-count');

    expect(res.status).toBe(200);
    expect(res.body.count).toBe(5);
  });
});

describe('POST /admin/users/import', () => {
  const importEvents = (type: string) =>
    (AuthEventService.log as any).mock.calls
      .map(([arg]: any[]) => arg)
      .filter((arg: any) => arg.type === type);

  beforeEach(() => {
    (getSystemConfig as any).mockResolvedValue(buildSystemConfig());
    (User.findAll as any).mockResolvedValue([]);
    (User.create as any).mockImplementation(async (values: any) => ({
      id: 'imported-1',
      ...values,
    }));
  });

  it('imports users and records each account and the batch against the acting admin', async () => {
    const res = await request(app)
      .post('/admin/users/import')
      .send({ source: 'csv', users: [{ externalId: 'emp-1', email: 'grace@example.com' }] });

    expect(res.status).toBe(200);
    expect(res.body.summary).toEqual({ created: 1, updated: 0, unchanged: 0, rejected: 0 });

    const [imported] = importEvents('admin_user_imported');
    expect(imported).toMatchObject({
      userId: 'imported-1',
      subjectEmail: 'grace@example.com',
      metadata: { source: 'csv', status: 'created', externalId: 'emp-1' },
    });
    expect(imported.actorUserId).toBeTruthy();

    const [completed] = importEvents('admin_user_import_completed');
    expect(completed.metadata).toEqual({
      source: 'csv',
      summary: { created: 1, updated: 0, unchanged: 0, rejected: 0 },
    });
  });

  it('records nothing for a dry run', async () => {
    const res = await request(app)
      .post('/admin/users/import')
      .send({ source: 'csv', dryRun: true, users: [{ email: 'grace@example.com' }] });

    expect(res.status).toBe(200);
    expect(res.body.dryRun).toBe(true);
    expect(User.create).not.toHaveBeenCalled();
    expect(importEvents('admin_user_imported')).toHaveLength(0);
    expect(importEvents('admin_user_import_completed')).toHaveLength(0);
  });

  it('refuses a row carrying a password hash', async () => {
    const res = await request(app)
      .post('/admin/users/import')
      .send({ source: 'csv', users: [{ email: 'grace@example.com', passwordHash: '$2b$10$x' }] });

    expect(res.status).toBe(400);
    expect(User.create).not.toHaveBeenCalled();
  });

  it('refuses a batch over the row limit', async () => {
    const users = Array.from({ length: 201 }, (_, i) => ({ email: `u${i}@example.com` }));

    const res = await request(app).post('/admin/users/import').send({ source: 'csv', users });

    expect(res.status).toBe(400);
  });
});

describe('POST /admin/users', () => {
  it('creates user successfully', async () => {
    (User.findOne as any).mockResolvedValue(null);

    (User.create as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
      phone: '+14155552671',
      roles: ['user'],
      emailVerificationToken: 'email-token',
    });

    const res = await request(app)
      .post('/admin/users')
      .send({
        email: 'test@example.com',
        phone: '+14155552671',
        roles: ['user'],
      });

    expect(res.status).toBe(201);
    expect(res.body.user).toBeDefined();
    expect(res.body.user).not.toHaveProperty('challenge');
    expect(res.body.user).not.toHaveProperty('emailVerificationToken');
  });

  it('creates user without a phone number', async () => {
    (User.findOne as any).mockResolvedValue(null);

    (User.create as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
      phone: null,
      roles: ['user'],
    });

    const res = await request(app)
      .post('/admin/users')
      .send({
        email: 'test@example.com',
        roles: ['user'],
      });

    expect(res.status).toBe(201);
    expect(User.create).toHaveBeenCalledWith(
      expect.objectContaining({
        email: 'test@example.com',
        phone: null,
        roles: ['user'],
      }),
    );
  });

  it('normalizes optional phone numbers on create', async () => {
    (User.findOne as any).mockResolvedValue(null);

    (User.create as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
      phone: '+14155552671',
      roles: ['user'],
    });

    const res = await request(app)
      .post('/admin/users')
      .send({
        email: 'test@example.com',
        phone: '+1 (415) 555-2671',
        roles: ['user'],
      });

    expect(res.status).toBe(201);
    expect(User.create).toHaveBeenCalledWith(
      expect.objectContaining({
        phone: '+14155552671',
      }),
    );
  });

  it('creates user with scoped roles', async () => {
    (User.findOne as any).mockResolvedValue(null);

    (User.create as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
      phone: '+14155552671',
      roles: ['admin:read'],
    });

    const res = await request(app)
      .post('/admin/users')
      .send({
        email: 'test@example.com',
        phone: '+14155552671',
        roles: ['admin:read'],
      });

    expect(res.status).toBe(201);
    expect(User.create).toHaveBeenCalledWith(
      expect.objectContaining({
        roles: ['admin:read'],
      }),
    );
  });

  it('rejects a role that is not in available_roles', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ available_roles: ['user', 'admin', 'admin:read', 'admin:write'] }),
    );

    const res = await request(app)
      .post('/admin/users')
      .send({ email: 'test@example.com', roles: ['admin:reed'] });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Invalid roles');
    expect(res.body.details.roles).toEqual(['admin:reed']);
    expect(User.create).not.toHaveBeenCalled();
  });

  it('accepts a scoped role that is in available_roles', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ available_roles: ['user', 'admin', 'admin:read', 'admin:write'] }),
    );
    (User.findOne as any).mockResolvedValue(null);
    (User.create as any).mockResolvedValue(buildUser({ roles: ['admin:read'] }));

    const res = await request(app)
      .post('/admin/users')
      .send({ email: 'test@example.com', roles: ['admin:read'] });

    expect(res.status).toBe(201);
  });

  it('skips validation when the role catalog is empty', async () => {
    (getSystemConfig as any).mockResolvedValue(buildSystemConfig({ available_roles: [] }));
    (User.findOne as any).mockResolvedValue(null);
    (User.create as any).mockResolvedValue(buildUser({ roles: ['anything'] }));

    const res = await request(app)
      .post('/admin/users')
      .send({ email: 'test@example.com', roles: ['anything'] });

    expect(res.status).toBe(201);
  });

  it('rejects scoped roles with invalid separators', async () => {
    const res = await request(app)
      .post('/admin/users')
      .send({
        email: 'test@example.com',
        phone: '+14155552671',
        roles: ['admin/read'],
      });

    expect(res.status).toBe(400);
  });

  it('returns 409 if user already exists', async () => {
    (User.findOne as any).mockResolvedValue(buildUser());

    const res = await request(app)
      .post('/admin/users')
      .send({
        email: 'test@example.com',
        phone: '+14155552671',
        roles: ['user'],
      });

    expect(res.status).toBe(409);
  });

  it('returns 400 for invalid payload', async () => {
    const res = await request(app).post('/admin/users').send({});

    expect(res.status).toBe(400);
  });
});

describe('PATCH /admin/users/:userId', () => {
  it('updates user successfully', async () => {
    const user = buildUser();

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin'] });

    expect(res.status).toBe(200);
    expect(user.update).toHaveBeenCalled();
    expect(res.body.user).not.toHaveProperty('emailVerificationToken');
  });

  it('refuses to take admin write from the last admin', async () => {
    const user = buildUser({ roles: ['admin'] });
    (User.findByPk as any).mockResolvedValue(user);
    (User.findAll as any).mockResolvedValue([]);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['user'] });

    expect(res.status).toBe(409);
    expect(res.body.error).toBe('last_admin');
    expect(user.update).not.toHaveBeenCalled();
  });

  it('updates scoped roles successfully', async () => {
    const user = buildUser();

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin:write'] });

    expect(res.status).toBe(200);
    expect(user.update).toHaveBeenCalledWith({ roles: ['admin:write'] });
  });

  it('rejects an update to a role that is not in available_roles', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ available_roles: ['user', 'admin', 'admin:read', 'admin:write'] }),
    );

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin:readonly'] });

    expect(res.status).toBe(400);
    expect(res.body.details.roles).toEqual(['admin:readonly']);
    expect(User.findByPk).not.toHaveBeenCalled();
  });

  it('revokes sessions, notifies both addresses and audits an email change', async () => {
    const { sendNoticeEmail } = await import('../../../src/services/messagingService.js');
    const user = buildUser({ email: 'old@example.com' });

    (User.findByPk as any).mockResolvedValue(user);
    (Session.update as any).mockResolvedValueOnce([2]);

    const res = await request(app).patch('/admin/users/user-1').send({ email: 'new@example.com' });

    expect(res.status).toBe(200);
    expect(User.sequelize!.transaction).toHaveBeenCalled();
    expect(user.update).toHaveBeenCalledWith({ email: 'new@example.com' }, expect.anything());
    expect(Session.update).toHaveBeenCalledWith(
      { revokedAt: expect.any(Date), revokedReason: 'admin_identity_change' },
      expect.objectContaining({ where: { userId: user.id, revokedAt: null } }),
    );
    // The cutoff, so a refresh racing the change cannot leave a session behind.
    expect(User.update).toHaveBeenCalledWith(
      { sessionsRevokedBefore: expect.any(Date) },
      expect.objectContaining({ where: { id: user.id } }),
    );
    expect(sendNoticeEmail).toHaveBeenCalledWith(
      'old@example.com',
      expect.any(String),
      expect.any(String),
    );
    expect(sendNoticeEmail).toHaveBeenCalledWith(
      'new@example.com',
      expect.any(String),
      expect.any(String),
    );
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'internal_user_updated_by_owner',
        metadata: expect.objectContaining({
          revokedSessions: 2,
          identityChanges: [
            expect.objectContaining({ field: 'email', previousSha256: expect.any(String) }),
          ],
          notices: [
            { field: 'email', recipient: 'previous', status: 'sent' },
            { field: 'email', recipient: 'new', status: 'sent' },
          ],
        }),
      }),
    );
  });

  it('does not send notices itself when the caller owns delivery', async () => {
    const { sendNoticeSms } = await import('../../../src/services/messagingService.js');
    const user = buildUser({ phone: '+14155552671' });

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .set('x-seamless-auth-delivery-mode', 'external')
      .send({ phone: '+14155552672' });

    expect(res.status).toBe(200);
    expect(Session.update).toHaveBeenCalled();
    expect(sendNoticeSms).not.toHaveBeenCalled();
  });

  it('leaves sessions alone when no identifier changes', async () => {
    const user = buildUser({ email: 'same@example.com' });

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ email: 'same@example.com', emailVerified: true });

    expect(res.status).toBe(200);
    expect(Session.update).not.toHaveBeenCalled();
  });

  it('clears phone state when phone is removed', async () => {
    const user = buildUser({ phone: '+14155552671', phoneVerified: true });

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app).patch('/admin/users/user-1').send({ phone: null });

    expect(res.status).toBe(200);
    expect(user.update).toHaveBeenCalledWith(
      { phone: null, phoneVerified: false },
      expect.anything(),
    );
  });

  it('rejects phoneVerified true without a phone number', async () => {
    const user = buildUser({ phone: null, phoneVerified: false });

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app).patch('/admin/users/user-1').send({ phoneVerified: true });

    expect(res.status).toBe(400);
    expect(user.update).not.toHaveBeenCalled();
  });

  it('returns 404 if user not found', async () => {
    (User.findByPk as any).mockResolvedValue(null);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin'] });

    expect(res.status).toBe(404);
  });

  it('returns 400 for invalid payload', async () => {
    const res = await request(app).patch('/admin/users/user-1').send({}); // empty

    expect(res.status).toBe(400);
  });

  it('returns 400 when missing userId', async () => {
    const res = await request(app)
      .patch('/admin/users/')
      .send({ roles: ['admin'] });

    expect([400, 404]).toContain(res.status);
  });

  it('rejects an invalid phone number on update', async () => {
    (User.findByPk as any).mockResolvedValue(buildUser());

    const res = await request(app).patch('/admin/users/user-1').send({ phone: '11111' });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Invalid update payload');
    expect(User.findByPk).toHaveBeenCalled();
  });

  it('resets phoneVerified when the phone number changes', async () => {
    const user = buildUser({ phone: '+14155552671', phoneVerified: true });

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app).patch('/admin/users/user-1').send({ phone: '+14155552672' });

    expect(res.status).toBe(200);
    expect(user.update).toHaveBeenCalledWith(
      expect.objectContaining({ phone: '+14155552672', phoneVerified: false }),
      expect.anything(),
    );
  });

  it('keeps phoneVerified when explicitly supplied alongside a new phone', async () => {
    const user = buildUser({ phone: '+14155552671', phoneVerified: false });

    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ phone: '+14155552672', phoneVerified: true });

    expect(res.status).toBe(200);
    expect(user.update).toHaveBeenCalledWith(
      expect.objectContaining({ phone: '+14155552672', phoneVerified: true }),
      expect.anything(),
    );
  });

  it('answers 409 when another account already holds the address or verified phone', async () => {
    const { UniqueConstraintError } = await import('sequelize');
    const user = buildUser();
    (user.update as any).mockRejectedValue(new UniqueConstraintError({}));
    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin'] });

    expect(res.status).toBe(409);
    expect(res.body.error).toBe('Email or phone number already in use');
  });

  it('returns 500 when the user update fails', async () => {
    const user = buildUser();
    (user.update as any).mockRejectedValue(new Error('boom'));
    (User.findByPk as any).mockResolvedValue(user);

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin'] });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to update user');
  });

  it('returns 400 when the user lookup throws', async () => {
    (User.findByPk as any).mockRejectedValue(new Error('boom'));

    const res = await request(app)
      .patch('/admin/users/user-1')
      .send({ roles: ['admin'] });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Could not update users');
  });
});

describe('GET /admin/users (additional branches)', () => {
  it('filters users by a search term', async () => {
    (User.findAll as any).mockResolvedValue([buildUser()]);
    (User.count as any).mockResolvedValue(1);

    const res = await request(app).get('/admin/users').query({ search: 'example' });

    expect(res.status).toBe(200);
    const where = (User.findAll as any).mock.calls[0][0].where;
    expect(where[Op.and][0][Op.or]).toBeDefined();
  });

  it('returns an empty list when findAll resolves null', async () => {
    (User.findAll as any).mockResolvedValue(null);
    (User.count as any).mockResolvedValue(0);

    const res = await request(app).get('/admin/users');

    expect(res.status).toBe(200);
    expect(res.body.users).toEqual([]);
  });

  it('applies the default window when none is sent', async () => {
    (User.findAll as any).mockResolvedValue([buildUser()]);
    (User.count as any).mockResolvedValue(1);

    const res = await request(app).get('/admin/users');

    expect(res.status).toBe(200);
    expect(User.findAll).toHaveBeenCalledWith(expect.objectContaining({ limit: 50, offset: 0 }));
  });

  it('applies the window that was sent', async () => {
    (User.findAll as any).mockResolvedValue([buildUser()]);
    (User.count as any).mockResolvedValue(400);

    const res = await request(app).get('/admin/users').query({ limit: 25, offset: 100 });

    expect(res.status).toBe(200);
    // The count is of everything matching, not of the page, so the caller can
    // tell there is more to ask for.
    expect(res.body.total).toBe(400);
    expect(User.findAll).toHaveBeenCalledWith(expect.objectContaining({ limit: 25, offset: 100 }));
  });

  it('trims the search term before matching', async () => {
    (User.findAll as any).mockResolvedValue([buildUser()]);
    (User.count as any).mockResolvedValue(1);

    const res = await request(app).get('/admin/users').query({ search: '  ada  ' });

    expect(res.status).toBe(200);
    const where = (User.findAll as any).mock.calls[0][0].where;
    expect(where[Op.and][0][Op.or]).toEqual([
      { email: { [Op.iLike]: '%ada%' } },
      { phone: { [Op.iLike]: '%ada%' } },
    ]);
  });

  // Previously unvalidated: the window went to Sequelize as it arrived, so a
  // limit of 100000 was honoured and a non-numeric one reached the database as
  // NaN.
  it('rejects a window outside the allowed range', async () => {
    const res = await request(app).get('/admin/users').query({ limit: 500 });

    expect(res.status).toBe(400);
    expect(User.findAll).not.toHaveBeenCalled();
  });

  it('rejects a non-numeric window', async () => {
    const res = await request(app).get('/admin/users').query({ limit: 'all' });

    expect(res.status).toBe(400);
    expect(User.findAll).not.toHaveBeenCalled();
  });

  // An all-whitespace term trims to nothing. Accepting it would build `%%`,
  // which matches every row, so a search that looks empty would silently
  // return the unfiltered list.
  it('rejects a search term that is only whitespace', async () => {
    const res = await request(app).get('/admin/users').query({ search: '   ' });

    expect(res.status).toBe(400);
    expect(User.findAll).not.toHaveBeenCalled();
  });
});

describe('POST /admin/users (additional branches)', () => {
  it('rejects an invalid phone number', async () => {
    const res = await request(app)
      .post('/admin/users')
      .send({ email: 'test@example.com', phone: '11111', roles: ['user'] });

    expect(res.status).toBe(400);
    expect(res.body.details.phone).toBe('Invalid phone number');
    expect(User.findOne).not.toHaveBeenCalled();
  });

  it('returns 500 when creation fails', async () => {
    (User.findOne as any).mockRejectedValue(new Error('boom'));

    const res = await request(app)
      .post('/admin/users')
      .send({ email: 'test@example.com', phone: '+14155552671', roles: ['user'] });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to create user');
  });
});

describe('DELETE /admin/users (additional branches)', () => {
  it('returns 200 when the user cannot be found for deletion', async () => {
    (User.findOne as any).mockResolvedValue(null);

    const res = await request(app).delete('/admin/users').send({ userId: 'missing' });

    expect(res.status).toBe(200);
  });

  it('returns 500 when the deletion lookup throws', async () => {
    (User.findOne as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).delete('/admin/users').send({ userId: 'user-1' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed');
  });
});

describe('GET /admin/users/:userId/anomalies (additional branches)', () => {
  it('aggregates related ips and agents', async () => {
    (AuthEvent.findAll as any)
      .mockResolvedValueOnce([
        { ip_address: '1.1.1.1', user_agent: 'UA' },
        { ip_address: null, user_agent: null },
      ])
      .mockResolvedValueOnce([]);

    const res = await request(app).get('/admin/users/user-1/anomalies');

    expect(res.status).toBe(200);
    expect(res.body.relatedIps).toEqual(['1.1.1.1']);
    expect(res.body.relatedAgents).toEqual(['UA']);
  });

  it('returns 500 when the anomaly lookup fails', async () => {
    (AuthEvent.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/admin/users/user-1/anomalies');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch anomalies');
  });
});

describe('admin session failure paths', () => {
  it('returns 500 when fetching user sessions fails', async () => {
    (Session.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get(`/admin/sessions/${testGuid}`);

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch sessions');
  });

  it('returns 500 when revoking all sessions fails', async () => {
    (Session.update as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).delete(`/admin/sessions/${testGuid}/revoke-all`);

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to revoke sessions');
  });

  it('returns 500 when a single session revoke fails', async () => {
    (Session.findOne as any)
      .mockResolvedValueOnce(buildFreshStepUpSession())
      .mockRejectedValueOnce(new Error('boom'));

    const res = await request(app).delete('/admin/sessions/by-id/session-x');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to revoke session');
  });
});

describe('POST /admin/users/:userId/recovery/device-replacement (additional branches)', () => {
  it('returns 404 when the recovery target is missing', async () => {
    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: new Date(), stepUpMethod: 'webauthn' }),
    );
    (User.findByPk as any).mockResolvedValue(null);

    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({ proofing: validProofing });

    expect(res.status).toBe(404);
    expect(res.body.error).toBe('User not found');
  });

  it('skips every action when all recovery flags are false', async () => {
    (Session.findOne as any).mockResolvedValue(
      buildSession({ stepUpVerifiedAt: new Date(), stepUpMethod: 'webauthn' }),
    );
    (User.findByPk as any).mockResolvedValue(buildUser({ id: testGuid }));

    const res = await request(app)
      .post(`/admin/users/${testGuid}/recovery/device-replacement`)
      .send({
        proofing: validProofing,
        revokeSessions: false,
        removePasskeys: false,
        disableTotp: false,
      });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({
      userId: testGuid,
      revokedSessions: 0,
      removedCredentials: 0,
      disabledTotpCredentials: 0,
    });
    expect(hardRevokeSession).not.toHaveBeenCalled();
    expect(TotpCredential.update).not.toHaveBeenCalled();
  });
});

describe('GET /admin/auth-events (additional branches)', () => {
  it('expands type filters and applies date and user filters', async () => {
    (AuthEvent.findAll as any).mockResolvedValue([]);
    (AuthEvent.count as any).mockResolvedValue(0);

    const res = await request(app)
      .get('/admin/auth-events')
      .query({
        type: ['login', 'otp', 'webauthn', 'magicLink', 'suspicious', 'custom'],
        from: '2026-01-01',
        to: '2026-02-01',
        userId: 'user-1',
      });

    expect(res.status).toBe(200);
    const where = (AuthEvent.findAll as any).mock.calls[0][0].where;
    expect(where.user_id).toBe('user-1');
    expect(where.created_at).toBeDefined();
    expect(where.type[Op.in]).toEqual(
      expect.arrayContaining([
        'login_success',
        'otp_success',
        'webauthn_login_success',
        'magic_link_success',
        'login_suspicious',
        'custom',
      ]),
    );
  });

  it('returns 500 when the auth events lookup fails', async () => {
    (AuthEvent.findAll as any).mockRejectedValue(new Error('boom'));
    (AuthEvent.count as any).mockResolvedValue(0);

    const res = await request(app).get('/admin/auth-events');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch events');
  });
});

describe('GET /admin/credential-count (additional branches)', () => {
  it('returns 500 when the credential count fails', async () => {
    (Credential.count as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/admin/credential-count');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to fetch credential count');
  });
});

describe('admin controller guards (direct invocation)', () => {
  function mockRes() {
    const res: any = {};
    res.status = vi.fn().mockReturnValue(res);
    res.json = vi.fn().mockReturnValue(res);
    return res;
  }

  it('rejects createUser with an invalid body', async () => {
    const res = mockRes();

    await createUser({ body: {} } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ error: 'Invalid payload' }));
  });

  // The lookup and the insert are two statements, so a second administrator, or a client
  // retrying a request that had already succeeded, reaches the insert with the row already
  // there. That is a duplicate, which the handler has an answer for, not a fault.
  it('answers 409 when createUser loses a race to the unique index', async () => {
    const res = mockRes();

    (User.findOne as any).mockResolvedValue(null);
    (User.create as any).mockRejectedValue(
      new UniqueConstraintError({ fields: { email: 'race@example.com' } }),
    );

    await createUser({ body: { email: 'race@example.com', roles: ['user'] } } as any, res);

    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith({ error: 'User already exists' });
  });

  it('still answers 500 when createUser fails for any other reason', async () => {
    const res = mockRes();

    (User.findOne as any).mockResolvedValue(null);
    (User.create as any).mockRejectedValue(new Error('connection reset'));

    await createUser({ body: { email: 'new@example.com', roles: ['user'] } } as any, res);

    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: 'Failed to create user' });
  });

  it('rejects updateUser when the user id is missing', async () => {
    const res = mockRes();

    await updateUser({ params: {}, body: { roles: ['admin'] } } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Bad request' });
  });

  it('rejects device-replacement recovery with an invalid body', async () => {
    const res = mockRes();

    await recoverUserForDeviceReplacement(
      { params: { userId: testGuid }, body: { revokeSessions: 'nope' } } as any,
      res,
    );

    expect(res.status).toHaveBeenCalledWith(400);
    expect(User.findByPk).not.toHaveBeenCalled();
  });

  it('rejects getAuthEvents with an invalid query', async () => {
    const res = mockRes();

    await getAuthEvents({ query: { limit: '5000' } } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid query params' });
  });
});

describe('getDatabaseSize', () => {
  it('returns the numeric database size', async () => {
    const index = await import('../../../src/models/index.js');
    const spy = vi.spyOn(index, 'getSequelize').mockReturnValue({
      query: vi.fn().mockResolvedValue([[{ size: '4096' }]]),
    } as any);

    const { getDatabaseSize } = await import('../../../src/controllers/admin.js');

    await expect(getDatabaseSize()).resolves.toBe(4096);
    spy.mockRestore();
  });
});
