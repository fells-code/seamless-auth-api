/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { randomInt, timingSafeEqual } from 'crypto';
import { Op, UniqueConstraintError } from 'sequelize';

import { reviewCodeFor } from '../lib/reviewAccounts.js';
import { OneTimeCode, OneTimeCodeChannel } from '../models/oneTimeCodes.js';
import { User } from '../models/users.js';
import { claimUnverifiedAccount, withLockedUser } from '../services/accountClaim.js';
import { sendOTPEmail, sendOTPSMS } from '../services/messagingService.js';
import getLogger from './logger.js';
import { hashSha256 } from './utils.js';

const logger = getLogger('utils.otp');
const EMAIL_OTP_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
const OTP_HASH_PREFIX = 'sha256:';

export interface GenerateOtpOptions {
  sendMessage?: boolean;
}

function safeStringEqual(left: string, right: string) {
  const leftBuffer = Buffer.from(left);
  const rightBuffer = Buffer.from(right);

  if (leftBuffer.length !== rightBuffer.length) {
    return false;
  }

  return timingSafeEqual(leftBuffer, rightBuffer);
}

function normalizeEmailOtp(token: string) {
  return token.trim().toUpperCase();
}

function normalizePhoneOtp(token: string) {
  return token.trim();
}

export function hashOtpToken(token: string) {
  return `${OTP_HASH_PREFIX}${hashSha256(token)}`;
}

/** Compares a submitted code with a stored `hashOtpToken` value in constant time. */
export function otpHashMatches(storedHash: string, code: string) {
  return safeStringEqual(storedHash, hashOtpToken(code.trim()));
}

const OTP_TTL_MS = 5 * 60 * 1000;

/**
 * Who a code belongs to: the sign-in or registration attempt an ephemeral token carries,
 * or the access session that asked for it. A code is only checked against the codes its
 * own attempt was sent, so a send from another attempt neither replaces it nor can be
 * used in its place.
 */
export interface OtpScope {
  attemptId?: string;
  sessionId?: string;
}

export function otpAttemptKey(scope: OtpScope): string {
  if (scope.attemptId) return `attempt:${scope.attemptId}`;
  if (scope.sessionId) return `session:${scope.sessionId}`;
  return 'unscoped';
}

async function storeOtp(
  user: User,
  channel: OneTimeCodeChannel,
  destination: string,
  code: string,
  scope: OtpScope,
) {
  const now = new Date();
  const attemptKey = otpAttemptKey(scope);

  await OneTimeCode.destroy({
    where: {
      userId: user.id,
      [Op.or]: [{ expiresAt: { [Op.lte]: now } }, { channel, attemptKey }],
    },
  });

  const issued = {
    destination,
    codeHash: hashOtpToken(code),
    expiresAt: new Date(now.getTime() + OTP_TTL_MS),
  };

  try {
    await OneTimeCode.create({ userId: user.id, channel, attemptKey, ...issued });
  } catch (error) {
    // A resend for the same attempt stored its row between the delete and this insert. The
    // code about to be sent is this one, so it replaces that row rather than failing the send.
    if (!(error instanceof UniqueConstraintError)) throw error;

    await OneTimeCode.update(issued, { where: { userId: user.id, channel, attemptKey } });
  }
}

/** Whether this attempt has a live code waiting on the channel. */
export async function hasPendingOtp(user: User, channel: OneTimeCodeChannel, scope: OtpScope) {
  const pending = await OneTimeCode.count({
    where: {
      userId: user.id,
      channel,
      attemptKey: otpAttemptKey(scope),
      expiresAt: { [Op.gt]: new Date() },
    },
  });

  return pending > 0;
}

// Deleting the row is the claim: two requests holding the same code cannot both delete it,
// so exactly one of them goes on to apply the verification. The user row is locked before
// it is read, so what `apply` decides from is what is saved.
async function consumeOtp(
  user: User,
  channel: OneTimeCodeChannel,
  destination: string | null,
  code: string,
  scope: OtpScope,
  apply: (user: User) => boolean,
): Promise<boolean> {
  if (!destination) return false;

  return User.sequelize!.transaction(async (transaction) => {
    const claimed = await OneTimeCode.destroy({
      where: {
        userId: user.id,
        channel,
        attemptKey: otpAttemptKey(scope),
        destination,
        codeHash: hashOtpToken(code),
        expiresAt: { [Op.gt]: new Date() },
      },
      transaction,
    });

    if (claimed === 0) return false;

    return withLockedUser(
      user,
      (locked) => {
        const current = channel === 'email' ? locked.email : locked.phone;
        return current === destination && apply(locked);
      },
      transaction,
    );
  });
}

export const generateRandomEmailOTP = (): string => {
  let result = '';
  for (let i = 0; i < 6; i++) {
    result += EMAIL_OTP_ALPHABET.charAt(randomInt(EMAIL_OTP_ALPHABET.length));
  }
  return result;
};

export const generateRandomPhoneOTP = (): number => {
  return randomInt(100000, 1000000);
};

export const generateEmailOTP = async (
  user: User,
  scope: OtpScope,
  options: GenerateOtpOptions = {},
): Promise<string> => {
  if (!user) {
    throw new Error('Cannot generate email OTP for non-exsistent user');
  }

  const reviewCode = reviewCodeFor(user.email);
  if (reviewCode) {
    logger.info('Issuing the configured review code to a review account');
  }
  const emailToken = reviewCode ?? generateRandomEmailOTP();

  try {
    await storeOtp(user, 'email', user.email, normalizeEmailOtp(emailToken), scope);
  } catch (error) {
    logger.error(`Error generate email OTP: ${error}`);
    throw new Error('Failed to set user OTP', { cause: error });
  }

  // Outside the wrap above so a DeliveryError reaches the caller as one.
  if (options.sendMessage !== false) {
    await sendOTPEmail(user.email, emailToken);
  }

  return emailToken;
};

export const generatePhoneOTP = async (
  user: User,
  scope: OtpScope,
  options: GenerateOtpOptions = {},
): Promise<number> => {
  if (!user) {
    throw new Error('Cannot generate phone OTP for non-exsistent user');
  }

  if (!user.phone) {
    throw new Error('Cannot generate phone OTP without a registered phone number');
  }

  const phoneToken = generateRandomPhoneOTP();

  try {
    await storeOtp(user, 'phone', user.phone, String(phoneToken), scope);
  } catch (error) {
    logger.error(`Error generate phone OTP: ${error}`);
    throw new Error('Failed to set user OTP', { cause: error });
  }

  if (options.sendMessage !== false) {
    await sendOTPSMS(user.phone, phoneToken);
  }

  return phoneToken;
};

export interface VerifyOtpOptions {
  /** Recorded as the attempt that verified the phone, which a later claim reads. */
  attemptId?: string;
  /**
   * Refuse once the account is verified. Proving a phone on an account that signs in takes
   * an access session, so the registration route must not succeed against a claim that
   * landed after it read the account.
   */
  unverifiedOnly?: boolean;
}

export const verifyPhoneOTP = async (
  user: User,
  verificationToken: string,
  scope: OtpScope,
  options: VerifyOtpOptions = {},
): Promise<{ user: User; verified: boolean }> => {
  let verified: boolean;

  try {
    verified = await consumeOtp(
      user,
      'phone',
      user.phone,
      normalizePhoneOtp(verificationToken),
      scope,
      (locked) => {
        if (options.unverifiedOnly && locked.verified) return false;

        locked.phoneVerified = true;
        locked.phoneVerifiedAttemptId = options.attemptId ?? null;

        if (locked.emailVerified && !locked.verified) {
          locked.verified = true;
        }
        return true;
      },
    );
  } catch (error) {
    logger.error(`Error verifying phone OTP: ${error}`);
    throw new Error('Failed to update user verification via phone OTP', { cause: error });
  }

  return { user, verified };
};

export const verifyEmailOTP = async (
  user: User,
  verificationToken: string,
  scope: OtpScope,
  options: Pick<VerifyOtpOptions, 'attemptId'> = {},
): Promise<{ user: User; verified: boolean }> => {
  let verified: boolean;

  try {
    verified = await consumeOtp(
      user,
      'email',
      user.email,
      normalizeEmailOtp(verificationToken),
      scope,
      (locked) => {
        locked.emailVerified = true;
        claimUnverifiedAccount(locked, options.attemptId);
        return true;
      },
    );
  } catch (error) {
    logger.error(`Error verifying email OTP: ${error}`);
    throw new Error('Failed to update user verification via email OTP', { cause: error });
  }

  return { user, verified };
};
