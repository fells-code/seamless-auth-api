import { Op } from 'sequelize';
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.unmock('../../../src/utils/otp.js');
vi.mock('../../../src/services/messagingService.js', () => ({
  sendOTPEmail: vi.fn(),
  sendOTPSMS: vi.fn(),
}));

import {
  generateRandomEmailOTP,
  generateRandomPhoneOTP,
  generateEmailOTP,
  generatePhoneOTP,
  hashOtpToken,
  hasPendingOtp,
  otpHashMatches,
  otpAttemptKey,
  verifyPhoneOTP,
  verifyEmailOTP,
} from '../../../src/utils/otp.js';

import { OneTimeCode } from '../../../src/models/oneTimeCodes.js';
import { User } from '../../../src/models/users.js';
import { sendOTPEmail, sendOTPSMS } from '../../../src/services/messagingService';

type Row = Record<string, any>;

const A = { attemptId: 'attempt-a' };
const B = { attemptId: 'attempt-b' };

function buildUser(overrides: any = {}) {
  return {
    id: 'user-1',
    email: 'test@example.com',
    phone: '+14155552671',

    emailVerified: false,
    phoneVerified: false,
    verified: false,

    update: vi.fn().mockResolvedValue(undefined),
    save: vi.fn().mockResolvedValue(undefined),
    reload: vi.fn().mockResolvedValue(undefined),

    ...overrides,
  };
}

function matches(row: Row, where: Row): boolean {
  return Reflect.ownKeys(where).every((key) => {
    const condition = where[key as string];
    if (key === Op.or) return condition.some((branch: Row) => matches(row, branch));

    const value = row[key as string];
    if (condition && typeof condition === 'object' && !(condition instanceof Date)) {
      return Object.getOwnPropertySymbols(condition).every((op) => {
        if (op === Op.gt) return +value > +condition[op];
        if (op === Op.lte) return +value <= +condition[op];
        throw new Error(`Unsupported operator ${String(op)}`);
      });
    }
    return value === condition;
  });
}

/** An in-memory `one_time_codes` that honours the where clauses the helpers write. */
function installOneTimeCodeStore() {
  const codes: Row[] = [];

  (OneTimeCode.create as any).mockImplementation(async (data: Row) => {
    codes.push({ ...data });
    return data;
  });
  (OneTimeCode.count as any).mockImplementation(
    async ({ where }: { where: Row }) => codes.filter((row) => matches(row, where)).length,
  );
  (OneTimeCode.destroy as any).mockImplementation(async ({ where }: { where: Row }) => {
    const hit = codes.filter((row) => matches(row, where));
    for (const row of hit) codes.splice(codes.indexOf(row), 1);
    return hit.length;
  });

  return codes;
}

function plant(codes: Row[], overrides: Row = {}) {
  codes.push({
    userId: 'user-1',
    channel: 'phone',
    attemptKey: otpAttemptKey(A),
    destination: '+14155552671',
    codeHash: hashOtpToken('123456'),
    expiresAt: new Date(Date.now() + 60_000),
    ...overrides,
  });
}

const emailRow = {
  channel: 'email',
  destination: 'test@example.com',
  codeHash: hashOtpToken('ABCDEF'),
};

let codes: Row[];

beforeEach(() => {
  codes = installOneTimeCodeStore();
});

describe('OTP utils', () => {
  describe('generateRandomEmailOTP', () => {
    it('returns 6 uppercase letters', () => {
      const otp = generateRandomEmailOTP();

      expect(otp).toHaveLength(6);
      expect(/^[A-Z]{6}$/.test(otp)).toBe(true);
    });
  });

  describe('generateRandomPhoneOTP', () => {
    it('returns 6 digit number', () => {
      const otp = generateRandomPhoneOTP();

      expect(otp).toBeGreaterThanOrEqual(100000);
      expect(otp).toBeLessThanOrEqual(999999);
    });
  });

  describe('otpHashMatches', () => {
    it('matches only the stored hash of the trimmed code', () => {
      expect(otpHashMatches(hashOtpToken('ABCDEF'), ' ABCDEF ')).toBe(true);
      expect(otpHashMatches(hashOtpToken('ABCDEF'), 'ABCDEG')).toBe(false);
      expect(otpHashMatches('ABCDEF', 'ABCDEF')).toBe(false);
    });
  });

  describe('otpAttemptKey', () => {
    it('keys on the attempt, then the session, and refuses neither', () => {
      expect(otpAttemptKey({ attemptId: 'a', sessionId: 's' })).toBe('attempt:a');
      expect(otpAttemptKey({ sessionId: 's' })).toBe('session:s');
      expect(() => otpAttemptKey({})).toThrow('needs an attempt or session scope');
    });
  });

  describe('generateEmailOTP', () => {
    it('replaces only its own attempt code, sweeping expired ones, then sends', async () => {
      const user = buildUser();
      const before = Date.now();

      const token = await generateEmailOTP(user as any, A);

      expect(OneTimeCode.destroy).toHaveBeenCalledWith({
        where: {
          userId: 'user-1',
          [Op.or]: [
            { expiresAt: { [Op.lte]: expect.any(Date) } },
            { channel: 'email', attemptKey: 'attempt:attempt-a' },
          ],
        },
      });
      expect(OneTimeCode.create).toHaveBeenCalledWith({
        userId: 'user-1',
        channel: 'email',
        attemptKey: 'attempt:attempt-a',
        destination: 'test@example.com',
        codeHash: hashOtpToken(token),
        expiresAt: expect.any(Date),
      });
      const [{ expiresAt }] = (OneTimeCode.create as any).mock.calls[0];
      expect(+expiresAt - before).toBeGreaterThanOrEqual(5 * 60 * 1000);
      expect(+expiresAt - Date.now()).toBeLessThanOrEqual(5 * 60 * 1000);
      expect((OneTimeCode.destroy as any).mock.invocationCallOrder[0]).toBeLessThan(
        (OneTimeCode.create as any).mock.invocationCallOrder[0],
      );
      expect(sendOTPEmail).toHaveBeenCalledWith('test@example.com', token);
    });

    it('leaves another attempt code in place and removes expired ones', async () => {
      plant(codes, { channel: 'email', attemptKey: 'attempt:attempt-b', destination: 'b' });
      plant(codes, {
        channel: 'email',
        attemptKey: 'attempt:attempt-c',
        expiresAt: new Date(Date.now() - 1),
      });
      plant(codes, { channel: 'email', attemptKey: 'attempt:attempt-a', destination: 'old' });
      plant(codes, { channel: 'phone', attemptKey: 'attempt:attempt-a' });

      await generateEmailOTP(buildUser() as any, A, { sendMessage: false });

      expect(codes.map((row) => [row.channel, row.attemptKey, row.destination])).toEqual([
        ['email', 'attempt:attempt-b', 'b'],
        ['phone', 'attempt:attempt-a', '+14155552671'],
        ['email', 'attempt:attempt-a', 'test@example.com'],
      ]);
      expect(sendOTPEmail).not.toHaveBeenCalled();
    });

    it('scopes a code asked for by an access session to that session', async () => {
      await generateEmailOTP(buildUser() as any, { sessionId: 'session-1' });

      expect(OneTimeCode.create).toHaveBeenCalledWith(
        expect.objectContaining({ attemptKey: 'session:session-1' }),
      );
    });

    it('throws if user missing', async () => {
      await expect(generateEmailOTP(null as any, A)).rejects.toThrow();
    });

    it('throws and sends nothing when the code cannot be stored', async () => {
      (OneTimeCode.create as any).mockRejectedValueOnce(new Error('fail'));

      await expect(generateEmailOTP(buildUser() as any, A)).rejects.toThrow(
        'Failed to set user OTP',
      );
      expect(sendOTPEmail).not.toHaveBeenCalled();
    });

    it('issues the configured code to a review account, which then verifies', async () => {
      process.env.REVIEW_ACCOUNT_EMAILS = 'test@example.com';
      process.env.REVIEW_ACCOUNT_CODE = 'REVUEW';
      try {
        const user = buildUser();

        const token = await generateEmailOTP(user as any, A);

        expect(token).toBe('REVUEW');
        expect(OneTimeCode.create).toHaveBeenCalledWith(
          expect.objectContaining({ codeHash: hashOtpToken('REVUEW') }),
        );
        expect(sendOTPEmail).toHaveBeenCalledWith('test@example.com', 'REVUEW');

        const result = await verifyEmailOTP(user as any, 'revuew', A);
        expect(result.verified).toBe(true);
      } finally {
        delete process.env.REVIEW_ACCOUNT_EMAILS;
        delete process.env.REVIEW_ACCOUNT_CODE;
      }
    });
  });

  describe('generatePhoneOTP', () => {
    it('stores the code for its attempt and the phone it is sent to, then sends', async () => {
      const token = await generatePhoneOTP(buildUser() as any, A);

      expect(OneTimeCode.destroy).toHaveBeenCalledWith({
        where: {
          userId: 'user-1',
          [Op.or]: [
            { expiresAt: { [Op.lte]: expect.any(Date) } },
            { channel: 'phone', attemptKey: 'attempt:attempt-a' },
          ],
        },
      });
      expect(OneTimeCode.create).toHaveBeenCalledWith({
        userId: 'user-1',
        channel: 'phone',
        attemptKey: 'attempt:attempt-a',
        destination: '+14155552671',
        codeHash: hashOtpToken(String(token)),
        expiresAt: expect.any(Date),
      });
      expect(sendOTPSMS).toHaveBeenCalledWith('+14155552671', token);
    });

    it('throws if user missing', async () => {
      await expect(generatePhoneOTP(null as any, A)).rejects.toThrow();
    });

    it('throws when the user has no registered phone number', async () => {
      const user = buildUser({ phone: null });

      await expect(generatePhoneOTP(user as any, A)).rejects.toThrow(
        'without a registered phone number',
      );
      expect(OneTimeCode.create).not.toHaveBeenCalled();
    });

    // A resend for the same attempt stored its row between the delete and the insert.
    it('replaces the row a concurrent resend stored, and sends this code', async () => {
      const { UniqueConstraintError } = await import('sequelize');
      (OneTimeCode.create as any).mockRejectedValueOnce(new UniqueConstraintError({}));
      const user = buildUser() as any;

      const code = await generatePhoneOTP(user, A);

      expect(OneTimeCode.update).toHaveBeenCalledWith(
        expect.objectContaining({ destination: user.phone, expiresAt: expect.any(Date) }),
        { where: { userId: user.id, channel: 'phone', attemptKey: otpAttemptKey(A) } },
      );
      expect(sendOTPSMS).toHaveBeenCalledWith(user.phone, code);
    });

    it('throws when the insert fails for another reason', async () => {
      (OneTimeCode.create as any).mockRejectedValueOnce(new Error('db down'));

      await expect(generatePhoneOTP(buildUser() as any, A)).rejects.toThrow(
        'Failed to set user OTP',
      );
      expect(OneTimeCode.update).not.toHaveBeenCalled();
    });

    it('throws when persisting the generated phone OTP fails', async () => {
      (OneTimeCode.destroy as any).mockRejectedValueOnce(new Error('db down'));

      await expect(generatePhoneOTP(buildUser() as any, A)).rejects.toThrow(
        'Failed to set user OTP',
      );
      expect(sendOTPSMS).not.toHaveBeenCalled();
    });
  });

  describe('hasPendingOtp', () => {
    it('counts only live codes for this attempt on the channel', async () => {
      const user = buildUser();

      expect(await hasPendingOtp(user as any, 'phone', A)).toBe(false);
      expect(OneTimeCode.count).toHaveBeenCalledWith({
        where: {
          userId: 'user-1',
          channel: 'phone',
          attemptKey: 'attempt:attempt-a',
          expiresAt: { [Op.gt]: expect.any(Date) },
        },
      });

      plant(codes, { attemptKey: 'attempt:attempt-b' });
      plant(codes, { expiresAt: new Date(Date.now() - 1) });
      plant(codes, { channel: 'email' });
      expect(await hasPendingOtp(user as any, 'phone', A)).toBe(false);

      plant(codes);
      expect(await hasPendingOtp(user as any, 'phone', A)).toBe(true);
    });
  });

  describe('verifyPhoneOTP', () => {
    it('verifies valid OTP', async () => {
      plant(codes);
      const user = buildUser({ emailVerified: true });

      const result = await verifyPhoneOTP(user as any, '123456', A);

      expect(result.verified).toBe(true);
      expect(user.phoneVerified).toBe(true);
      expect(user.verified).toBe(true);
      expect(user.reload).toHaveBeenCalledWith({ transaction: {}, lock: true });
      expect(user.save).toHaveBeenCalledWith({ transaction: {} });
      expect(codes).toHaveLength(0);
    });

    it("claims the code by the caller's own attempt and destination", async () => {
      plant(codes);

      await verifyPhoneOTP(buildUser() as any, ' 123456 ', A);

      expect(OneTimeCode.destroy).toHaveBeenCalledWith({
        where: {
          userId: 'user-1',
          channel: 'phone',
          attemptKey: 'attempt:attempt-a',
          destination: '+14155552671',
          codeHash: hashOtpToken('123456'),
          expiresAt: { [Op.gt]: expect.any(Date) },
        },
        transaction: {},
      });
    });

    it.each([
      ['a wrong code', {}, '654321', A],
      ['a code sent to another attempt', {}, '123456', B],
      ['an expired code', { expiresAt: new Date(Date.now() - 1) }, '123456', A],
      ['a code sent to an earlier phone', { destination: '+14155550000' }, '123456', A],
    ])('verifies nothing for %s', async (_name, row, code, scope) => {
      plant(codes, row);
      const user = buildUser({ emailVerified: true });

      const result = await verifyPhoneOTP(user as any, code, scope);

      expect(result.verified).toBe(false);
      expect(user.reload).not.toHaveBeenCalled();
      expect(user.save).not.toHaveBeenCalled();
      expect(user.phoneVerified).toBe(false);
      expect(codes).toHaveLength(1);
    });

    it('verifies nothing when a concurrent request claimed the code first', async () => {
      (OneTimeCode.destroy as any).mockResolvedValueOnce(0);
      const user = buildUser({ emailVerified: true });

      const result = await verifyPhoneOTP(user as any, '123456', A, { attemptId: 'attempt-a' });

      expect(result.verified).toBe(false);
      expect(user.reload).not.toHaveBeenCalled();
      expect(user.save).not.toHaveBeenCalled();
      expect(user.phoneVerified).toBe(false);
      expect(user.phoneVerifiedAttemptId).toBeUndefined();
    });

    it('records the attempt that verified the phone', async () => {
      plant(codes);
      const user = buildUser();

      await verifyPhoneOTP(user as any, '123456', A, { attemptId: 'attempt-a' });

      expect(user.phoneVerified).toBe(true);
      expect(user.phoneVerifiedAttemptId).toBe('attempt-a');
      expect(user.verified).toBe(false);
    });

    it('fails when the locked row no longer holds the phone the code went to', async () => {
      plant(codes);
      const user = buildUser();
      user.reload.mockImplementationOnce(async () => {
        user.phone = '+14155550000';
      });

      const result = await verifyPhoneOTP(user as any, '123456', A);

      expect(result.verified).toBe(false);
      expect(user.phoneVerified).toBe(false);
      expect(user.save).not.toHaveBeenCalled();
    });

    it('fails a registration verify once a claim verified the account first', async () => {
      // The planted-phone race: the owner's email claim lands after this request read the
      // account as unverified. The locked reread sees the claim and the phone is refused.
      plant(codes);
      const user = buildUser();
      user.reload.mockImplementationOnce(async () => {
        Object.assign(user, { verified: true, emailVerified: true });
      });

      const result = await verifyPhoneOTP(user as any, '123456', A, {
        attemptId: 'attempt-a',
        unverifiedOnly: true,
      });

      expect(result.verified).toBe(false);
      expect(user.phoneVerified).toBe(false);
      expect(user.phoneVerifiedAttemptId).toBeUndefined();
      expect(user.save).not.toHaveBeenCalled();
    });

    it('verifies a phone on a verified account when not limited to unverified ones', async () => {
      plant(codes);
      const user = buildUser({ verified: true, emailVerified: true });

      const result = await verifyPhoneOTP(user as any, '123456', A);

      expect(result.verified).toBe(true);
      expect(user.phoneVerified).toBe(true);
      expect(user.save).toHaveBeenCalled();
    });

    it('verifies nothing for an account without a phone', async () => {
      const user = buildUser({ phone: null });

      expect((await verifyPhoneOTP(user as any, '123456', A)).verified).toBe(false);
      expect(OneTimeCode.destroy).not.toHaveBeenCalled();
    });

    it('throws when the claim fails', async () => {
      (OneTimeCode.destroy as any).mockRejectedValueOnce(new Error('db down'));

      await expect(verifyPhoneOTP(buildUser() as any, '123456', A)).rejects.toThrow(
        'Failed to update user verification via phone OTP',
      );
    });
  });

  describe('verifyEmailOTP', () => {
    it('verifies valid OTP (case insensitive)', async () => {
      plant(codes, emailRow);
      const user = buildUser({ phone: null });

      const result = await verifyEmailOTP(user as any, 'abcdef', A);

      expect(result.verified).toBe(true);
      expect(user.emailVerified).toBe(true);
      expect(user.verified).toBe(true);
      expect(user.save).toHaveBeenCalledWith({ transaction: {} });
      expect(OneTimeCode.destroy).toHaveBeenCalledWith({
        where: expect.objectContaining({
          channel: 'email',
          attemptKey: 'attempt:attempt-a',
          destination: 'test@example.com',
          codeHash: hashOtpToken('ABCDEF'),
        }),
        transaction: {},
      });
      // The claim drops codes other attempts requested before the address was proven.
      expect(OneTimeCode.destroy).toHaveBeenCalledWith({
        where: { userId: user.id, attemptKey: { [Op.ne]: 'attempt:attempt-a' } },
        transaction: {},
      });
    });

    it("leaves other attempts' codes alone on an account that was already claimed", async () => {
      plant(codes, emailRow);
      const user = buildUser({ phone: null, verified: true, emailVerified: true });

      expect((await verifyEmailOTP(user as any, 'abcdef', A)).verified).toBe(true);
      expect(OneTimeCode.destroy).toHaveBeenCalledTimes(1);
    });

    it('returns false for invalid token', async () => {
      plant(codes, emailRow);
      const user = buildUser();

      const result = await verifyEmailOTP(user as any, 'wrong', A);

      expect(result.verified).toBe(false);
      expect(user.save).not.toHaveBeenCalled();
    });

    it('returns false for a code sent to another attempt', async () => {
      plant(codes, { ...emailRow, attemptKey: 'attempt:attempt-b' });
      const user = buildUser();

      expect((await verifyEmailOTP(user as any, 'abcdef', A)).verified).toBe(false);
      expect(user.emailVerified).toBe(false);
    });

    it('fails when the locked row no longer holds the address the code went to', async () => {
      plant(codes, emailRow);
      const user = buildUser();
      user.reload.mockImplementationOnce(async () => {
        user.email = 'changed@example.com';
      });

      const result = await verifyEmailOTP(user as any, 'abcdef', A);

      expect(result.verified).toBe(false);
      expect(user.emailVerified).toBe(false);
      expect(user.save).not.toHaveBeenCalled();
    });

    it('verifies nothing when a concurrent request claimed the code first', async () => {
      (OneTimeCode.destroy as any).mockResolvedValueOnce(0);
      const user = buildUser({ phone: null });

      const result = await verifyEmailOTP(user as any, 'abcdef', A);

      expect(result.verified).toBe(false);
      expect(user.save).not.toHaveBeenCalled();
      expect(user.emailVerified).toBe(false);
      expect(user.verified).toBe(false);
    });

    it('throws when the claim fails', async () => {
      (OneTimeCode.destroy as any).mockRejectedValueOnce(new Error('db down'));

      await expect(verifyEmailOTP(buildUser() as any, 'abcdef', A)).rejects.toThrow(
        'Failed to update user verification via email OTP',
      );
    });

    describe('a phone verified before the address was proven', () => {
      // Anyone can start a registration for an address and verify their own phone on
      // the account it creates. Only the attempt that verified the phone keeps it.
      const pending = (overrides: any = {}, attemptKey = 'attempt:attempt-a') => {
        plant(codes, { ...emailRow, attemptKey });
        return buildUser({
          phoneVerified: true,
          phoneVerifiedAttemptId: 'attempt-a',
          ...overrides,
        });
      };

      it('is kept when the same attempt verifies the email (phone-first sign up)', async () => {
        const user = pending();

        await verifyEmailOTP(user as any, 'abcdef', A, { attemptId: 'attempt-a' });

        expect(user.verified).toBe(true);
        expect(user.phone).toBe('+14155552671');
        expect(user.phoneVerified).toBe(true);
        expect(user.phoneVerifiedAttemptId).toBeNull();
      });

      it('is removed when a different attempt verifies the email', async () => {
        const user = pending({}, 'attempt:attempt-b');

        await verifyEmailOTP(user as any, 'abcdef', B, { attemptId: 'attempt-b' });

        expect(user.verified).toBe(true);
        expect(user.phone).toBeNull();
        expect(user.phoneVerified).toBe(false);
        expect(user.phoneVerifiedAttemptId).toBeNull();
      });

      it('is removed when the attempt is unknown', async () => {
        const user = pending();

        await verifyEmailOTP(user as any, 'abcdef', A);

        expect(user.phone).toBeNull();
        expect(user.phoneVerified).toBe(false);
      });

      it('is removed when it was verified after this request read the account', async () => {
        // The stale copy shows no phone; the locked reread shows the one another attempt
        // verified meanwhile, and that is what the claim decides from.
        const user = pending({ phone: null, phoneVerified: false, phoneVerifiedAttemptId: null });
        user.reload.mockImplementationOnce(async () => {
          Object.assign(user, {
            phone: '+14155559999',
            phoneVerified: true,
            phoneVerifiedAttemptId: 'attempt-b',
          });
        });

        const result = await verifyEmailOTP(user as any, 'abcdef', A, { attemptId: 'attempt-a' });

        expect(result.verified).toBe(true);
        expect(user.phone).toBeNull();
        expect(user.phoneVerified).toBe(false);
        expect(user.save).toHaveBeenCalledTimes(1);
      });

      it('is left alone once the account is already verified', async () => {
        const user = pending({ verified: true, emailVerified: true }, 'attempt:attempt-b');

        const result = await verifyEmailOTP(user as any, 'abcdef', B, { attemptId: 'attempt-b' });

        expect(result.verified).toBe(true);
        expect(user.phone).toBe('+14155552671');
        expect(user.phoneVerified).toBe(true);
      });
    });
  });
});

it('rejects legacy plaintext phone OTP values (hashed-only after hardening)', async () => {
  plant(codes, { codeHash: '123456' });

  const result = await verifyPhoneOTP(buildUser({ emailVerified: true }) as any, '123456', A);

  expect(result.verified).toBe(false);
});

it('rejects legacy plaintext email OTP values (hashed-only after hardening)', async () => {
  plant(codes, { ...emailRow, codeHash: 'ABCDEF' });

  const result = await verifyEmailOTP(buildUser({ phone: null }) as any, 'abcdef', A);

  expect(result.verified).toBe(false);
});

describe('OTP regression: hardened behavior', () => {
  it('email OTP round-trips: a generated token verifies against the stored hash', async () => {
    const user = buildUser();
    const token = await generateEmailOTP(user as any, A, { sendMessage: false });

    expect((await verifyEmailOTP(user as any, token, A)).verified).toBe(true);
  });

  it('email OTP round-trip is case-insensitive', async () => {
    const user = buildUser();
    const token = await generateEmailOTP(user as any, A, { sendMessage: false });

    expect((await verifyEmailOTP(user as any, token.toLowerCase(), A)).verified).toBe(true);
  });

  it('phone OTP round-trips: a generated token verifies against the stored hash', async () => {
    const user = buildUser();
    const token = await generatePhoneOTP(user as any, A, { sendMessage: false });

    expect((await verifyPhoneOTP(user as any, String(token), A)).verified).toBe(true);
  });

  it('a code verifies once', async () => {
    const user = buildUser();
    const token = await generatePhoneOTP(user as any, A, { sendMessage: false });

    expect((await verifyPhoneOTP(user as any, String(token), A)).verified).toBe(true);
    expect((await verifyPhoneOTP(user as any, String(token), A)).verified).toBe(false);
  });

  it('a send for one attempt does not replace the code another attempt holds', async () => {
    const user = buildUser();
    const first = await generatePhoneOTP(user as any, A, { sendMessage: false });
    const second = await generatePhoneOTP(user as any, B, { sendMessage: false });

    expect(codes).toHaveLength(2);
    expect((await verifyPhoneOTP(user as any, String(second), B)).verified).toBe(true);
    expect((await verifyPhoneOTP(user as any, String(first), A)).verified).toBe(true);
  });

  it('a code does not verify on another attempt', async () => {
    const user = buildUser();
    const token = await generateEmailOTP(user as any, A, { sendMessage: false });

    expect((await verifyEmailOTP(user as any, token, B)).verified).toBe(false);
    expect(codes).toHaveLength(1);
  });

  it('stores OTPs hashed at rest (sha256: prefix, never the plaintext code)', async () => {
    const token = await generateEmailOTP(buildUser() as any, A, { sendMessage: false });
    const [{ codeHash }] = (OneTimeCode.create as any).mock.calls[0];

    expect(codeHash).toMatch(/^sha256:[a-f0-9]{64}$/);
    expect(codeHash).not.toContain(token);
  });
});

describe('OTP verification save failures', () => {
  it('throws when persisting a verified phone OTP fails', async () => {
    plant(codes);
    const user = buildUser({
      emailVerified: true,
      save: vi.fn().mockRejectedValue(new Error('db down')),
    });

    await expect(verifyPhoneOTP(user as any, '123456', A)).rejects.toThrow(
      'Failed to update user verification via phone OTP',
    );
    expect(user.save).toHaveBeenCalled();
  });

  it('throws when persisting a verified email OTP fails', async () => {
    plant(codes, emailRow);
    const user = buildUser({
      phone: null,
      save: vi.fn().mockRejectedValue(new Error('db down')),
    });

    await expect(verifyEmailOTP(user as any, 'abcdef', A)).rejects.toThrow(
      'Failed to update user verification via email OTP',
    );
    expect(user.save).toHaveBeenCalled();
  });

  it('leaves an already-verified user verified after email OTP', async () => {
    plant(codes, emailRow);
    const user = buildUser({ phone: null, verified: true });

    const result = await verifyEmailOTP(user as any, 'abcdef', A);

    expect(result.verified).toBe(true);
    expect(user.verified).toBe(true);
  });

  it('runs the claim and the save in one transaction', async () => {
    const tx = { id: 'tx' };
    (User.sequelize!.transaction as any).mockImplementationOnce((fn: any) => fn(tx));
    plant(codes);
    const user = buildUser();

    await verifyPhoneOTP(user as any, '123456', A);

    expect(OneTimeCode.destroy).toHaveBeenCalledWith(expect.objectContaining({ transaction: tx }));
    expect(user.reload).toHaveBeenCalledWith({ transaction: tx, lock: true });
    expect(user.save).toHaveBeenCalledWith({ transaction: tx });
  });
});
