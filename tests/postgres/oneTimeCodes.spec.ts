import { randomUUID } from 'crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { getSequelize, initializeModels } from '../../src/models/index.js';
import { OneTimeCode } from '../../src/models/oneTimeCodes.js';
import { User } from '../../src/models/users.js';
import {
  generateEmailOTP,
  generatePhoneOTP,
  hasPendingOtp,
  verifyEmailOTP,
  verifyPhoneOTP,
} from '../../src/utils/otp.js';

async function createUser(values: Partial<User> = {}) {
  const id = randomUUID();
  await User.create({ id, email: `codes-${id}@example.com`, roles: ['user'], ...values });
  return (await User.findByPk(id))!;
}

const send = { sendMessage: false };

beforeAll(async () => {
  await initializeModels();
});

afterAll(async () => {
  await getSequelize().close();
});

// Codes used to share one slot on the user, so a second attempt's send replaced the code
// the first was waiting on. Each attempt now holds its own row.
describe('one-time codes per attempt', () => {
  it('keeps a code for each attempt, and each verifies only on its own', async () => {
    const user = await createUser({ verified: true, emailVerified: true });
    const a = { attemptId: randomUUID() };
    const b = { attemptId: randomUUID() };

    const codeA = await generateEmailOTP(user, a, send);
    const codeB = await generateEmailOTP(user, b, send);

    expect(await OneTimeCode.count({ where: { userId: user.id } })).toBe(2);
    await expect(hasPendingOtp(user, 'email', a)).resolves.toBe(true);
    await expect(hasPendingOtp(user, 'email', b)).resolves.toBe(true);

    if (codeA !== codeB) {
      expect((await verifyEmailOTP(user, codeA, b)).verified).toBe(false);
    }
    expect((await verifyEmailOTP(user, codeA, a)).verified).toBe(true);
    expect((await verifyEmailOTP(user, codeB, b)).verified).toBe(true);
    expect(await OneTimeCode.count({ where: { userId: user.id } })).toBe(0);
  });

  it("drops other attempts' codes when one attempt claims the account", async () => {
    const user = await createUser({ phone: `+1415${String(Date.now()).slice(-7)}` });
    const owner = { attemptId: randomUUID() };
    const other = { attemptId: randomUUID() };

    const ownerCode = await generateEmailOTP(user, owner, send);
    const otherPhoneCode = await generatePhoneOTP(user, other, send);

    expect((await verifyEmailOTP(user, ownerCode, owner)).verified).toBe(true);
    expect(await OneTimeCode.count({ where: { userId: user.id } })).toBe(0);
    expect((await verifyPhoneOTP(user, String(otherPhoneCode), other)).verified).toBe(false);
  });

  it('does not verify a code on an attempt that was never sent one', async () => {
    const user = await createUser({ phone: `+1415${String(Date.now()).slice(-7)}` });
    const a = { attemptId: randomUUID() };

    const code = await generatePhoneOTP(user, a, send);

    expect((await verifyPhoneOTP(user, String(code), { attemptId: randomUUID() })).verified).toBe(
      false,
    );
    expect((await verifyPhoneOTP(user, String(code), { sessionId: randomUUID() })).verified).toBe(
      false,
    );
    await expect(verifyPhoneOTP(user, String(code), {})).rejects.toThrow();
    await expect(User.findByPk(user.id)).resolves.toMatchObject({ phoneVerified: false });

    expect((await verifyPhoneOTP(user, String(code), a)).verified).toBe(true);
    await expect(User.findByPk(user.id)).resolves.toMatchObject({ phoneVerified: true });
  });

  it('replaces only the same attempt code on a resend', async () => {
    const user = await createUser();
    const a = { attemptId: randomUUID() };

    const first = await generateEmailOTP(user, a, send);
    const second = await generateEmailOTP(user, a, send);

    expect(await OneTimeCode.count({ where: { userId: user.id } })).toBe(1);
    if (first !== second) {
      expect((await verifyEmailOTP(user, first, a)).verified).toBe(false);
    }
    expect((await verifyEmailOTP(user, second, a)).verified).toBe(true);
  });

  it('does not verify a code once the address it went to has changed', async () => {
    const user = await createUser();
    const a = { attemptId: randomUUID() };
    const code = await generateEmailOTP(user, a, send);

    await User.update({ email: `moved-${user.id}@example.com` }, { where: { id: user.id } });
    await user.reload();

    expect((await verifyEmailOTP(user, code, a)).verified).toBe(false);
    await expect(User.findByPk(user.id)).resolves.toMatchObject({ emailVerified: false });
  });

  it('goes with the user', async () => {
    const user = await createUser();
    await generateEmailOTP(user, { attemptId: randomUUID() }, send);

    await user.destroy();

    expect(await OneTimeCode.count({ where: { userId: user.id } })).toBe(0);
  });
});
