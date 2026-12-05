/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import crypto from 'crypto';
import { Request, Response } from 'express';
import { Op } from 'sequelize';
import { z } from 'zod';

import { classifyDeviceClass } from '../lib/deviceClass.js';
import { canReturnExternalDelivery } from '../lib/externalDelivery.js';
import { MagicLinkToken } from '../models/magicLinks.js';
import { User } from '../models/users.js';
import {
  MagicLinkConfirmBodySchema,
  MagicLinkRequestQuerySchema,
} from '../schemas/magiclink.requests.js';
import {
  claimUnverifiedAccount,
  discardOtherAttemptsCodes,
  withLockedUser,
} from '../services/accountClaim.js';
import { AuthEventService } from '../services/authEventService.js';
import { rejectWeakFactorForBreakGlass } from '../services/breakGlassService.js';
import { passkeyEnrollmentPrompt } from '../services/enrollmentService.js';
import {
  getLoginPolicy,
  isLoginMethodEnabled,
  isPasskeyRequiredForUser,
} from '../services/loginPolicyService.js';
import {
  MagicLinkRedirectNotAllowedError,
  resolveMagicLinkUrl,
} from '../services/magicLinkRedirect.js';
import { sendMagicLinkEmail } from '../services/messagingService.js';
import { issueSessionAndRespond } from '../services/sessionIssuance.js';
import { verifyJwtWithKid } from '../services/sessionService.js';
import { invalidateChallengesForUser } from '../services/webauthnChallengeService.js';
import { AuthenticatedRequest, RouteRequest } from '../types/types.js';
import getLogger from '../utils/logger.js';
import { hashDeviceFingerprint, hashSha256 } from '../utils/utils.js';

const logger = getLogger('magic-links');

const TTL_MINUTES = 15;

async function rejectDisabledMagicLink(
  req: Request,
  res: Response,
  user?: { id: string; email?: string | null; roles?: string[] | null } | null,
) {
  if (user && (await rejectWeakFactorForBreakGlass(user, 'magic_link', req, res))) {
    return true;
  }

  const policy = await getLoginPolicy();

  if (
    isLoginMethodEnabled(policy, 'magic_link') &&
    !(user?.id && (await isPasskeyRequiredForUser(user.id, policy)))
  ) {
    return false;
  }

  await AuthEventService.log({
    userId: user?.id ?? null,
    type: 'login_failed',
    req,
    metadata: { reason: 'Login method disabled', method: 'magic_link' },
  });

  res.status(403).json({ error: 'login_method_disabled' });
  return true;
}

/**
 * For a refusal that checked nothing the caller had to know. Recorded, but not as a failed
 * sign-in: anyone with a pre-auth token from `/login` can produce one, so counting it
 * toward lockout let a stranger lock an account's code factors without guessing.
 */
async function logMagicLinkRefusal(req: Request, reason: string, userId: string) {
  await AuthEventService.log({
    userId,
    type: 'login_suspicious',
    req,
    metadata: { reason, flow: 'magic_link' },
  });
}

async function logMagicLinkFailure(req: Request, reason: string, userId?: string | null) {
  await AuthEventService.log({
    userId: userId ?? null,
    type: 'magic_link_failed',
    req,
    metadata: { reason },
  });
}

// The query is Zod-validated by defineRoute before this runs, so redirectUri is a string
// or absent rather than Express 5's wider parsed-query type.
type MagicLinkRequest = Request<
  Record<string, string>,
  unknown,
  unknown,
  z.infer<typeof MagicLinkRequestQuerySchema>
>;

export async function requestMagicLink(req: MagicLinkRequest, res: Response) {
  const authReq = req as AuthenticatedRequest;
  const preAuthUser = authReq.user;
  const useExternalDelivery = await canReturnExternalDelivery(req);

  if (await rejectDisabledMagicLink(req, res, preAuthUser)) {
    return;
  }

  const user = await User.findOne({ where: { email: preAuthUser.email } });

  if (!user) {
    return res.json({
      message: 'If an account exists, a login link has been sent.',
    });
  }

  const rawToken = crypto.randomBytes(32).toString('base64url');
  const tokenHash = hashSha256(rawToken);
  const rawCode = crypto.randomBytes(32).toString('base64url');

  let redirect_url: string;

  try {
    redirect_url = await resolveMagicLinkUrl(rawToken, rawCode, req.query.redirectUri);
  } catch (error) {
    if (error instanceof MagicLinkRedirectNotAllowedError) {
      await logMagicLinkRefusal(req, 'Redirect URI not allowed', user.id);
      return res.status(400).json({ error: 'Redirect URI is not allowed' });
    }

    throw error;
  }

  const { ip_hash, user_agent_hash } = hashDeviceFingerprint(req.ip, req.headers['user-agent']);

  if (!ip_hash || !user_agent_hash) {
    logger.error('Could not identify devive metadata to send a magic link');
    return res.status(400).json({ error: 'Invalid device data' });
  }

  // The poll collects the session by attempt, so a link without one could never be
  // collected. Every ephemeral token minted by a current server carries it.
  if (!authReq.attemptId) {
    await logMagicLinkRefusal(req, 'Ephemeral token has no attempt id', user.id);
    return res.status(400).json({ error: 'Invalid request' });
  }
  // Only this attempt's earlier links. Anyone who knows the address can start an attempt,
  // so expiring every link for the user would let them void the one the owner is opening.
  await MagicLinkToken.update(
    { expires_at: new Date() },
    {
      where: {
        user_id: user.id,
        attempt_id: authReq.attemptId,
      },
    },
  );

  const magicLinkRecord = await MagicLinkToken.create({
    user_id: user.id,
    token_hash: tokenHash,
    code_hash: hashSha256(rawCode),
    // Without the fragment, so a read of this table yields no code to confirm with.
    redirect_url: redirect_url.split('#')[0],
    ip_hash,
    user_agent_hash,
    attempt_id: authReq.attemptId,
    requested_device_class: classifyDeviceClass(req.headers['user-agent']),
    expires_at: new Date(Date.now() + TTL_MINUTES * 60 * 1000),
  });

  if (!useExternalDelivery) {
    try {
      await sendMagicLinkEmail(user.email, rawToken, redirect_url);
    } catch {
      if (magicLinkRecord.id) {
        await MagicLinkToken.update(
          { expires_at: new Date() },
          {
            where: {
              id: magicLinkRecord.id,
            },
          },
        );
      }

      await logMagicLinkFailure(req, 'Delivery failed', user.id);
      return res.status(500).json({ error: 'Failed to deliver magic link' });
    }
  }

  await AuthEventService.log({
    userId: user.id,
    type: 'magic_link_requested',
    req,
  });

  return res.json({
    message: 'If an account exists, a login link has been sent.',
    ...(useExternalDelivery
      ? {
          delivery: {
            kind: 'magic_link_email',
            to: user.email,
            token: rawToken,
            magicLinkUrl: redirect_url,
          },
        }
      : {}),
  });
}

async function findUsableLink(req: RouteRequest, res: Response) {
  const { token } = req.params;

  if (await rejectDisabledMagicLink(req, res)) {
    return null;
  }

  if (!token) {
    res.status(400).json({ error: 'Missing verification token' });
    return null;
  }

  const record = await MagicLinkToken.findOne({
    where: { token_hash: hashSha256(token) },
  });

  if (!record) {
    logger.warn('No magic link found for supplied token');
    await logMagicLinkFailure(req, 'Invalid verification token');
    res.status(400).json({ error: 'Invalid verification token' });
    return null;
  }

  if (record.used_at) {
    logger.warn('Magic link token is already used');
    await logMagicLinkFailure(req, 'Token already used', record.user_id);
    res.status(400).json({ error: 'Invalid verification token' });
    return null;
  }

  // A link from before attempt binding has no poll that could collect it.
  if (record.expires_at < new Date() || !record.attempt_id) {
    logger.warn('Magic link token expired');
    await logMagicLinkFailure(req, 'Token expired', record.user_id);
    res.status(400).json({ error: 'Invalid verification token' });
    return null;
  }

  return record;
}

async function consumeLink(
  req: RouteRequest,
  res: Response,
  record: MagicLinkToken,
  confirmation: 'same_device' | 'confirmed',
) {
  logger.info('Magic link being consumed');

  const [updated] = await MagicLinkToken.update(
    { used_at: new Date() },
    {
      where: {
        id: record.id,
        used_at: null,
      },
    },
  );

  if (!updated) {
    logger.error('Magic link token was not consumed');
    await logMagicLinkFailure(req, 'Failed to consume token', record.user_id);
    return res.status(500).json({ error: 'Failed to use token' });
  }

  await AuthEventService.log({
    userId: record.user_id,
    type: 'magic_link_success',
    req,
    metadata: { reason: 'Magic link token consumed', confirmation },
  });

  return res.status(200).json({ message: 'Success' });
}

/**
 * Whether the request that opened the link comes from the device that asked for it.
 *
 * The pre-auth token, when the adapter forwards it, proves the attempt. Without it the
 * IP and user agent are the only signal, which people behind one address with the same
 * browser can share. They count only when a trusted adapter vouched for them: otherwise
 * every request carries the adapter's own address, and every device would look like the
 * one that asked.
 *
 * This only decides whether the client asks the person before confirming. It is not a
 * reason to consume the link: the attempt belongs to whoever requested it, and anyone
 * can request a link for someone else's address.
 */
async function openedOnRequestingDevice(req: RouteRequest, record: MagicLinkToken) {
  const auth = req.headers.authorization;

  if (auth?.startsWith('Bearer ')) {
    const payload = await verifyJwtWithKid(auth.slice(7), 'ephemeral').catch(() => null);

    if (payload) {
      return payload.jti === record.attempt_id;
    }
  }

  if (!(req as RouteRequest & { trustedClientIp?: string }).trustedClientIp) {
    return false;
  }

  const { ip_hash, user_agent_hash } = hashDeviceFingerprint(req.ip, req.headers['user-agent']);

  return (
    Boolean(record.ip_hash && record.user_agent_hash) &&
    record.ip_hash === ip_hash &&
    record.user_agent_hash === user_agent_hash
  );
}

function codeMatches(code: string, codeHash: string) {
  const presented = Buffer.from(hashSha256(code));
  const stored = Buffer.from(codeHash);

  return presented.length === stored.length && crypto.timingSafeEqual(presented, stored);
}

/**
 * Describes a link without consuming it.
 *
 * Consuming takes the code from the link's fragment, which only the confirm request
 * carries. The token alone is in the query string, which is the part of a URL that leaks
 * through a Referer, an analytics beacon or an access log, so it must not be enough to
 * sign anyone in, even from the device that requested the link.
 */
export async function verifyMagicLink(req: RouteRequest, res: Response) {
  logger.debug('Verifying magic link');

  const record = await findUsableLink(req, res);

  if (!record) {
    return;
  }

  const sameDevice = await openedOnRequestingDevice(req, record);

  await AuthEventService.log({
    userId: record.user_id,
    type: 'magic_link_confirmation_required',
    req,
    metadata: { sameDevice },
  });

  return res.status(409).json({
    error: 'confirmation_required',
    message: sameDevice
      ? 'Confirm to finish signing in.'
      : 'This link was requested from another device. Confirm to sign that device in.',
    sameDevice,
    requestedFrom: {
      deviceClass: record.requested_device_class ?? 'unknown',
      requestedAt: new Date(record.created_at).toISOString(),
    },
  });
}

export async function confirmMagicLink(
  req: Request<Record<string, string>, unknown, z.infer<typeof MagicLinkConfirmBodySchema>>,
  res: Response,
) {
  const record = await findUsableLink(req, res);

  if (!record) {
    return;
  }

  // A link from before codes existed was mailed without one, so nothing can prove it.
  if (!record.code_hash || !codeMatches(req.body.code, record.code_hash)) {
    logger.warn('Magic link code did not match');

    // Someone holding the token without the code is what a leaked query string looks
    // like, so the link is spent rather than left open to further guesses.
    await MagicLinkToken.update(
      { expires_at: new Date() },
      { where: { id: record.id, used_at: null } },
    );
    await logMagicLinkFailure(req, 'Invalid confirmation code', record.user_id);
    return res.status(400).json({ error: 'Invalid verification token' });
  }

  const sameDevice = await openedOnRequestingDevice(req, record);

  return consumeLink(req, res, record, sameDevice ? 'same_device' : 'confirmed');
}

export async function pollMagicLinkConfirmation(req: Request, res: Response) {
  const authReq = req as AuthenticatedRequest;
  const preAuthUser = authReq.user;

  if (await rejectDisabledMagicLink(req, res, preAuthUser)) {
    return;
  }

  const user = await User.findOne({ where: { email: preAuthUser.email } });

  if (!user) {
    return res.status(400).json({
      error: 'Failed',
    });
  }

  if (!authReq.attemptId) {
    await logMagicLinkRefusal(req, 'Ephemeral token has no attempt id', user.id);
    return res.status(400).json({ error: 'Invalid request' });
  }

  const record = await MagicLinkToken.findOne({
    where: {
      user_id: user.id,
      attempt_id: authReq.attemptId,
      expires_at: { [Op.gt]: new Date() },
    },
  });

  if (!record) {
    logger.warn('No magic link token');
    return res.status(204).end();
  }

  // A mismatch answers as a link nobody has clicked, which is all a decoy can answer.
  const { ip_hash, user_agent_hash } = hashDeviceFingerprint(req.ip, req.headers['user-agent']);

  if (record.ip_hash && record.ip_hash !== ip_hash) {
    await logMagicLinkRefusal(req, 'Polling device IP mismatch', user.id);
    return res.status(204).end();
  }

  if (record.user_agent_hash && record.user_agent_hash !== user_agent_hash) {
    await logMagicLinkRefusal(req, 'Polling device user agent mismatch', user.id);
    return res.status(204).end();
  }

  if (record.used_at && record.expires_at > new Date()) {
    // One session per confirmed link. A second check for the same attempt, such as the
    // tab the link opened in when the requesting tab already collected the session, is
    // told the link is done without being handed another session.
    const [redeemed] = await MagicLinkToken.update(
      { redeemed_at: new Date() },
      { where: { id: record.id, redeemed_at: null } },
    );

    if (!redeemed) {
      return res.status(200).json({ message: 'Success' });
    }

    await AuthEventService.log({
      userId: record.user_id,
      type: 'magic_link_poll_completed_successfully',
      req,
    });

    await withLockedUser(user, async (locked, transaction) => {
      if (!claimUnverifiedAccount(locked, authReq.attemptId)) return false;

      await discardOtherAttemptsCodes(locked, { attemptId: authReq.attemptId }, transaction);
      return true;
    });

    // A different route completed the sign-in, so any half-finished WebAuthn
    // ceremony for this user should not still be redeemable.
    await invalidateChallengesForUser(user.id);

    await AuthEventService.log({
      userId: user.id,
      type: 'registration_success',
      req,
      metadata: {},
    });

    const issued = await issueSessionAndRespond({
      method: 'magic_link',
      user: {
        id: user.id,
        email: user.email,
        phone: user.phone,
        roles: user.roles ?? [],
      },
      req,
      res,
      extraFields: await passkeyEnrollmentPrompt(user.id),
    });
    if (!issued) return;

    await user.update({
      lastLogin: new Date(),
    });

    return;
  }
  return res.status(204).end();
}
