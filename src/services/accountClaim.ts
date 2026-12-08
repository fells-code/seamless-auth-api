/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { Op, type Transaction } from 'sequelize';

import { otpAttemptKey, type OtpScope } from '../lib/otpScope.js';
import { OneTimeCode } from '../models/oneTimeCodes.js';
import { User } from '../models/users.js';

/**
 * Marks an unverified account as claimed by the attempt that just proved its email
 * address. Does not save; use {@link withLockedUser} so it reads the row as it is now.
 *
 * Anyone can start a registration for an address and verify a phone on the account it
 * creates, so a phone verified before the address was proven only stays if the same
 * attempt verified it. Phone-first sign up does exactly that; a phone planted through an
 * earlier attempt by someone else does not. Every route that proves the address and
 * completes registration must go through here, or it keeps the planted phone.
 */
export function claimUnverifiedAccount(user: User, attemptId?: string): boolean {
  if (user.verified) return false;

  user.verified = true;
  user.emailVerified = true;

  if (user.phoneVerified && (!attemptId || user.phoneVerifiedAttemptId !== attemptId)) {
    user.phone = null;
    user.phoneVerified = false;
  }
  user.phoneVerifiedAttemptId = null;

  return true;
}

/**
 * Runs `apply` on the user's row as it stands, locked until `apply`'s changes are saved.
 *
 * A claim decides whether to keep a phone from the phone columns, and a phone verification
 * decides whether it may run from `verified`. Read from a copy loaded earlier in the
 * request, either could act on a value the other had just changed, and keep a phone it
 * should have wiped. Holding the row lock serialises them. `apply` returning false saves
 * nothing.
 */
export async function withLockedUser(
  user: User,
  apply: (user: User, transaction: Transaction) => boolean | Promise<boolean>,
  transaction?: Transaction,
): Promise<boolean> {
  const run = async (tx: Transaction) => {
    await user.reload({ transaction: tx, lock: true });

    if (!(await apply(user, tx))) return false;

    await user.save({ transaction: tx });
    return true;
  };

  return transaction ? run(transaction) : User.sequelize!.transaction(run);
}

/**
 * Drops the codes other attempts are still waiting on, once an account has been claimed.
 * They were requested before anyone proved the address, so none may finish a flow on the
 * account it now is. With no scope, every pending code goes.
 */
export async function discardOtherAttemptsCodes(
  user: User,
  scope: OtpScope | null,
  transaction: Transaction,
): Promise<void> {
  const keep = scope?.attemptId || scope?.sessionId ? otpAttemptKey(scope) : null;

  await OneTimeCode.destroy({
    where: keep ? { userId: user.id, attemptKey: { [Op.ne]: keep } } : { userId: user.id },
    transaction,
  });
}
