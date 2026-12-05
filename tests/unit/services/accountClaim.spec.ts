import { Op } from 'sequelize';
import { describe, expect, it, vi } from 'vitest';

import { OneTimeCode } from '../../../src/models/oneTimeCodes.js';
import { User } from '../../../src/models/users.js';
import {
  claimUnverifiedAccount,
  discardOtherAttemptsCodes,
  withLockedUser,
} from '../../../src/services/accountClaim.js';

function user(overrides: Record<string, unknown> = {}) {
  return {
    verified: false,
    emailVerified: false,
    phone: '+15550100',
    phoneVerified: true,
    phoneVerifiedAttemptId: 'attempt-a',
    ...overrides,
  } as never as Parameters<typeof claimUnverifiedAccount>[0];
}

describe('claimUnverifiedAccount', () => {
  it('verifies the account and its email', () => {
    const account = user();

    expect(claimUnverifiedAccount(account, 'attempt-a')).toBe(true);
    expect(account).toEqual(
      expect.objectContaining({
        verified: true,
        emailVerified: true,
        phoneVerifiedAttemptId: null,
      }),
    );
  });

  it('keeps a phone the claiming attempt verified', () => {
    const account = user();

    claimUnverifiedAccount(account, 'attempt-a');

    expect(account).toEqual(expect.objectContaining({ phone: '+15550100', phoneVerified: true }));
  });

  it.each([['attempt-b'], [undefined]])(
    'drops a phone verified by another attempt (%s)',
    (attempt) => {
      const account = user();

      claimUnverifiedAccount(account, attempt);

      expect(account).toEqual(
        expect.objectContaining({
          phone: null,
          phoneVerified: false,
          phoneVerifiedAttemptId: null,
        }),
      );
    },
  );

  it('does nothing to a verified account', () => {
    const account = user({ verified: true, emailVerified: true });

    expect(claimUnverifiedAccount(account, 'attempt-b')).toBe(false);
    expect(account).toEqual(expect.objectContaining({ phone: '+15550100', phoneVerified: true }));
  });
});

describe('withLockedUser', () => {
  function lockable(overrides: Record<string, unknown> = {}) {
    return {
      ...user(overrides),
      reload: vi.fn(),
      save: vi.fn(),
    } as any;
  }

  it('saves nothing when apply declines', async () => {
    const account = lockable();
    const apply = vi.fn(() => false);

    await expect(withLockedUser(account, apply)).resolves.toBe(false);

    expect(account.reload).toHaveBeenCalledWith({ transaction: {}, lock: true });
    expect(apply).toHaveBeenCalledWith(account, {});
    expect(account.save).not.toHaveBeenCalled();
  });

  it('reuses a transaction it is given', async () => {
    const account = lockable();
    const tx = { id: 'outer' } as any;

    await expect(withLockedUser(account, () => true, tx)).resolves.toBe(true);

    expect(User.sequelize!.transaction).not.toHaveBeenCalled();
    expect(account.reload).toHaveBeenCalledWith({ transaction: tx, lock: true });
    expect(account.save).toHaveBeenCalledWith({ transaction: tx });
  });

  it('opens a transaction of its own otherwise', async () => {
    const account = lockable();
    const tx = { id: 'own' };
    vi.mocked(User.sequelize!.transaction).mockImplementationOnce(((fn: any) => fn(tx)) as any);

    await expect(withLockedUser(account, async () => true)).resolves.toBe(true);

    expect(User.sequelize!.transaction).toHaveBeenCalledTimes(1);
    expect(account.reload).toHaveBeenCalledWith({ transaction: tx, lock: true });
    expect(account.save).toHaveBeenCalledWith({ transaction: tx });
  });

  it('decides from the row as reloaded, not the copy it was handed', async () => {
    const account = lockable({ verified: false });
    account.reload.mockImplementationOnce(async () => {
      account.verified = true;
    });

    await expect(
      withLockedUser(account, (locked) => claimUnverifiedAccount(locked, 'attempt-b')),
    ).resolves.toBe(false);

    expect(account.phone).toBe('+15550100');
    expect(account.save).not.toHaveBeenCalled();
  });
});

describe('discardOtherAttemptsCodes', () => {
  const tx = {} as never;
  const account = { id: 'user-1' } as never;

  it("keeps only the claiming attempt's codes", async () => {
    await discardOtherAttemptsCodes(account, { attemptId: 'a' }, tx);

    expect(OneTimeCode.destroy).toHaveBeenCalledWith({
      where: { userId: 'user-1', attemptKey: { [Op.ne]: 'attempt:a' } },
      transaction: tx,
    });
  });

  it('keys on the session when there is no attempt', async () => {
    await discardOtherAttemptsCodes(account, { sessionId: 's' }, tx);

    expect(OneTimeCode.destroy).toHaveBeenCalledWith({
      where: { userId: 'user-1', attemptKey: { [Op.ne]: 'session:s' } },
      transaction: tx,
    });
  });

  it.each([[null], [{}]])('drops every pending code without a scope (%o)', async (scope) => {
    await discardOtherAttemptsCodes(account, scope, tx);

    expect(OneTimeCode.destroy).toHaveBeenCalledWith({
      where: { userId: 'user-1' },
      transaction: tx,
    });
  });
});
