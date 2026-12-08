import { randomUUID } from 'crypto';
import { QueryTypes } from 'sequelize';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { getSequelize, initializeModels } from '../../src/models/index.js';
import { AuthEventService } from '../../src/services/authEventService.js';
import { getLifetimeMetrics } from '../../src/services/lifetimeMetrics.js';

async function total(counter: string) {
  const [row] = await getSequelize().query<{ total: string }>(
    'SELECT total FROM lifetime_totals WHERE counter = :counter',
    { replacements: { counter }, type: QueryTypes.SELECT },
  );
  return Number(row?.total ?? 0);
}

async function createUser() {
  const id = randomUUID();
  await getSequelize().query(
    `INSERT INTO users (id, email, roles, created_at, updated_at)
     VALUES (:id, :email, ARRAY[]::varchar[], now(), now())`,
    { replacements: { id, email: `${id}@lifetime.test` } },
  );
  return id;
}

beforeAll(async () => {
  await initializeModels();
});

afterAll(async () => {
  await getSequelize().close();
});

describe('lifetime_totals', () => {
  it('counts every audit event as it is written and keeps the count after retention deletes it', async () => {
    const before = await total('event:webauthn_login_success');

    await AuthEventService.logContext({ type: 'webauthn_login_success' });
    await AuthEventService.logContext({ type: 'webauthn_login_success' });
    expect(await total('event:webauthn_login_success')).toBe(before + 2);

    await getSequelize().transaction(async (transaction) => {
      await getSequelize().query("SET LOCAL seamless.audit_retention = 'on'", { transaction });
      await getSequelize().query("DELETE FROM auth_events WHERE type = 'webauthn_login_success'", {
        transaction,
      });
    });

    expect(await total('event:webauthn_login_success')).toBe(before + 2);
  });

  it('counts users created by any path and keeps the count when one is deleted', async () => {
    const before = await total('users_created');

    const id = await createUser();
    expect(await total('users_created')).toBe(before + 1);

    await getSequelize().query('DELETE FROM users WHERE id = :id', { replacements: { id } });
    expect(await total('users_created')).toBe(before + 1);
  });

  it.each([
    ['UPDATE', "UPDATE lifetime_totals SET total = 0 WHERE counter = 'users_created'"],
    ['DELETE', "DELETE FROM lifetime_totals WHERE counter = 'users_created'"],
    ['INSERT', "INSERT INTO lifetime_totals (counter, total, since) VALUES ('forged', 1, now())"],
    ['TRUNCATE', 'TRUNCATE lifetime_totals'],
  ])('refuses a direct %s', async (_op, sql) => {
    await expect(getSequelize().query(sql)).rejects.toThrow(/lifetime_totals/);
  });

  it('reads the totals back as lifetime metrics', async () => {
    await AuthEventService.logContext({ type: 'verify_otp_failed' });
    const metrics = await getLifetimeMetrics();

    expect(metrics.loginFailed).toBeGreaterThanOrEqual(1);
    expect(metrics.passkeyUsage).toBe(await total('event:webauthn_login_success'));
    expect(metrics.usersCreated).toBe(await total('users_created'));
    expect(metrics.countedSince).not.toBeNull();
  });
});
