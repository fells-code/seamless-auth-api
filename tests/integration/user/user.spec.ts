import { Op } from 'sequelize';
import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Application } from 'express';

import { createApp } from '../../../src/app';
import { Credential } from '../../../src/models/credentials.js';
import { Session } from '../../../src/models/sessions.js';
import { User } from '../../../src/models/users.js';
import { AuthEventService } from '../../../src/services/authEventService.js';
import { buildCredential } from '../../factories/credentialFactory.js';
import { buildFreshStepUpSession } from '../../factories/sessionFactory.js';
import { revokeOrphanedChildSessions } from '../../../src/services/sessionService.js';

let app: Application;

vi.mock('../../../src/middleware/attachAuthMiddleware.js', async (importOriginal) => {
  const actual =
    await importOriginal<typeof import('../../../src/middleware/attachAuthMiddleware.js')>();

  return {
    ...actual,
    attachAuthMiddleware: () => (req: any, _res: any, next: any) => {
      if (req.headers['x-omit-user'] !== 'true') {
        req.user = {
          id: 'user-1',
          email: 'test@example.com',
          phone: '+14155552671',
          roles: ['user'],
          lastLogin: null,
        };
      }

      req.sessionId = 'session-1';
      if (req.headers['x-recovery-session'] === 'true') req.recoverySession = true;
      next();
    },
  };
});

beforeAll(async () => {
  app = await createApp();
});

beforeEach(() => {
  // DELETE /users/delete needs a fresh step-up; the session lookup is how it is read.
  (Session.findOne as any).mockResolvedValue(buildFreshStepUpSession());
  vi.clearAllMocks();
});

describe('GET /users/me', () => {
  it('returns user and credentials', async () => {
    (Credential.findAll as any).mockResolvedValue([buildCredential()]);

    const res = await request(app).get('/users/me');

    expect(res.status).toBe(200);
    expect(res.body.user.id).toBe('user-1');
    expect(res.body.credentials).toHaveLength(1);
    expect(res.body.credentials[0]).not.toHaveProperty('publicKey');
    expect(res.body.credentials[0]).not.toHaveProperty('userId');
    expect(JSON.stringify(res.body.user)).not.toContain('challenge');
  });

  it('says whether the session is a recovery session', async () => {
    (Credential.findAll as any).mockResolvedValue([]);

    const normal = await request(app).get('/users/me');
    const recovery = await request(app).get('/users/me').set('x-recovery-session', 'true');

    expect(normal.body.recovery).toBe(false);
    expect(recovery.status).toBe(200);
    expect(recovery.body.recovery).toBe(true);
  });

  it('returns 404 when no user', async () => {
    const res = await request(app).get('/users/me').set('x-omit-user', 'true');

    expect(res.status).toBe(404);
  });

  it('handles error path', async () => {
    (Credential.findAll as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).get('/users/me');

    expect(res.status).toBe(500);
  });
});

describe('POST /users/credentials', () => {
  it('updates credential', async () => {
    const cred = buildCredential();

    (Credential.findOne as any).mockResolvedValue(cred);

    const res = await request(app)
      .post('/users/credentials')
      .send({ id: 'cred-1', friendlyName: 'Updated' });

    expect(res.status).toBe(200);
    expect(cred.update).toHaveBeenCalled();
    expect(res.body.credential).not.toHaveProperty('publicKey');
    expect(res.body.credential).not.toHaveProperty('userId');
  });

  it('returns 404 when credential not found', async () => {
    (Credential.findOne as any).mockResolvedValue(null);

    const res = await request(app).post('/users/credentials').send({ id: 'bad' });

    expect(res.status).toBe(404);
  });
});

describe('DELETE /users/delete', () => {
  it('deletes user successfully', async () => {
    const cred = buildCredential();

    (User.findOne as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
      phone: '+14155552671',
      destroy: vi.fn(),
    });

    (Credential.findAll as any).mockResolvedValue([cred]);

    const res = await request(app).delete('/users/delete');

    expect(res.status).toBe(200);
  });

  it('refuses to let the last admin delete their own account', async () => {
    const destroy = vi.fn();
    (User.findOne as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
      phone: '+14155552671',
      roles: ['admin'],
      destroy,
    });
    (User.findAll as any).mockResolvedValue([]);

    const res = await request(app).delete('/users/delete');

    expect(res.status).toBe(409);
    expect(res.body.error).toBe('last_admin');
    expect(destroy).not.toHaveBeenCalled();
    expect(Credential.findAll).not.toHaveBeenCalled();
  });

  it('handles missing user gracefully', async () => {
    (User.findOne as any).mockResolvedValue(null);

    const res = await request(app).delete('/users/delete');

    expect(res.status).toBe(200);
  });

  it('handles error path', async () => {
    (User.findOne as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).delete('/users/delete');

    expect([200, 500]).toContain(res.status);
  });
});

describe('DELETE /users/credentials', () => {
  it('deletes credential successfully', async () => {
    const cred = buildCredential();

    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(2);

    const res = await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(200);
    expect(cred.destroy).toHaveBeenCalled();
  });

  // Removing a passkey changes what the account can sign in with, so it has to leave an
  // audit record, and the credential.removed webhook is built from it.
  it('audits the removal of a passkey', async () => {
    const cred = buildCredential();

    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(2);

    const res = await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(200);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'credentials_deleted',
        metadata: expect.objectContaining({ credential: 'passkey', credentialId: cred.id }),
      }),
    );
  });

  it('signs out every other session and keeps the caller', async () => {
    const cred = buildCredential();

    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(2);
    (Session.update as any).mockResolvedValueOnce([2]).mockResolvedValue([0]);

    const res = await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(200);
    expect(Session.update).toHaveBeenCalledWith(
      { revokedAt: expect.any(Date), revokedReason: 'credential_deleted' },
      {
        where: expect.objectContaining({
          userId: 'user-1',
          id: { [Op.ne]: 'session-1' },
          revokedAt: null,
        }),
      },
    );
    expect(revokeOrphanedChildSessions).toHaveBeenCalledWith({
      userId: 'user-1',
      parentSessionId: null,
    });
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'credentials_deleted',
        metadata: expect.objectContaining({ revokedSessions: 2 }),
      }),
    );
  });

  it('signs nothing out when the credential is not deleted', async () => {
    const cred = buildCredential();

    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(1);

    await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(Session.update).not.toHaveBeenCalledWith(
      expect.objectContaining({ revokedReason: 'credential_deleted' }),
      expect.anything(),
    );
  });

  it('rejects deleting last credential', async () => {
    const cred = buildCredential();

    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(1);

    const res = await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(400);
  });

  it('returns 404 when credential not found', async () => {
    (Credential.findOne as any).mockResolvedValue(null);

    const res = await request(app).delete('/users/credentials').send({ id: 'bad' });

    expect(res.status).toBe(404);
  });

  it('keeps the passkey when the sessions cannot be revoked', async () => {
    const cred = buildCredential();
    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(2);
    (Session.update as any).mockRejectedValue(new Error('boom'));

    const res = await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(500);
    expect(cred.destroy).not.toHaveBeenCalled();
  });

  it('returns 500 when destroy fails', async () => {
    const cred = buildCredential();
    (cred.destroy as any).mockRejectedValue(new Error('boom'));
    (Credential.findOne as any).mockResolvedValue(cred);
    (Credential.count as any).mockResolvedValue(2);

    const res = await request(app).delete('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to delete credential');
  });

  it('returns 401 when unauthenticated', async () => {
    const res = await request(app)
      .delete('/users/credentials')
      .set('x-omit-user', 'true')
      .send({ id: 'cred-1' });

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('unauthorized');
  });
});

describe('POST /users/credentials (additional branches)', () => {
  it('keeps the existing friendlyName when none is provided', async () => {
    const cred = buildCredential({ friendlyName: 'Existing' });
    (Credential.findOne as any).mockResolvedValue(cred);

    const res = await request(app).post('/users/credentials').send({ id: 'cred-1' });

    expect(res.status).toBe(200);
    expect(cred.update).toHaveBeenCalledWith({ friendlyName: 'Existing' });
  });

  it('returns 500 when update fails', async () => {
    const cred = buildCredential();
    (cred.update as any).mockRejectedValue(new Error('boom'));
    (Credential.findOne as any).mockResolvedValue(cred);

    const res = await request(app)
      .post('/users/credentials')
      .send({ id: 'cred-1', friendlyName: 'Updated' });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to update credential');
  });

  it('returns 401 when unauthenticated', async () => {
    const res = await request(app)
      .post('/users/credentials')
      .set('x-omit-user', 'true')
      .send({ id: 'cred-1', friendlyName: 'Updated' });

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('Unauthorized');
  });
});

describe('user not-found branches', () => {
  it('returns 404 from GET /users/me when unauthenticated', async () => {
    const res = await request(app).get('/users/me').set('x-omit-user', 'true');

    expect(res.status).toBe(404);
  });

  it('refuses DELETE /users/delete with no user before reaching the handler', async () => {
    const res = await request(app).delete('/users/delete').set('x-omit-user', 'true');

    expect(res.status).toBe(401);
    expect(res.body.error).toBe('unauthorized');
  });
});
