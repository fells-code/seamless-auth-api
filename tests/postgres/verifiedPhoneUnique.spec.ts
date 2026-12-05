import { randomUUID } from 'crypto';
import { UniqueConstraintError } from 'sequelize';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { getSequelize, initializeModels } from '../../src/models/index.js';

type Models = Awaited<ReturnType<typeof initializeModels>>;

let User: Models['User'];

function createUser(phone: string, phoneVerified = false) {
  const id = randomUUID();
  return User.create({ id, email: `phone-${id}@example.com`, phone, phoneVerified });
}

beforeAll(async () => {
  ({ User } = await initializeModels());
});

afterAll(async () => {
  await getSequelize().close();
});

describe('phone uniqueness', () => {
  it('lets unverified accounts hold the same number', async () => {
    const phone = `+1415555${String(Math.floor(Math.random() * 10_000)).padStart(4, '0')}`;

    await createUser(phone);
    await expect(createUser(phone)).resolves.toBeTruthy();
  });

  it('lets the owner verify a number a stranger attached without proving it', async () => {
    const phone = '+14155550101';
    await createUser(phone);
    const owner = await createUser(phone);

    await expect(owner.update({ phoneVerified: true })).resolves.toBeTruthy();
  });

  it('refuses a second account verifying a number one already has', async () => {
    const phone = '+14155550102';
    await createUser(phone, true);
    const second = await createUser(phone);

    await expect(second.update({ phoneVerified: true })).rejects.toBeInstanceOf(
      UniqueConstraintError,
    );
    await expect(createUser(phone, true)).rejects.toBeInstanceOf(UniqueConstraintError);
  });
});
