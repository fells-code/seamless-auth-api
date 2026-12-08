/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { DefaultFlowRateLimits } from '@seamless-auth/types';
import { NextFunction, Request, Response } from 'express';
import rateLimit, { ipKeyGenerator, RateLimitRequestHandler } from 'express-rate-limit';

import { getSystemConfig } from '../config/getSystemConfig.js';
import { AuthenticatedRequest } from '../types/types.js';
import { normalizePhoneNumber } from '../utils/utils.js';
import { rateLimitsDisabled } from './rateLimitsDisabled.js';
import { TOO_MANY_REQUESTS_BODY } from './tooManyRequests.js';

async function getConfiguredRateLimit() {
  const { rate_limit } = await getSystemConfig();

  return rate_limit ?? 50;
}

// An IPv6 client is keyed on its /56, the library's default, rather than its address.
// A single host typically holds a whole /64, and keyed per address it could take a fresh
// bucket for every request.
function clientAddressKey(req: Request) {
  const address = req.ip ?? req.socket.remoteAddress;

  return address ? ipKeyGenerator(address) : 'unknown';
}

/**
 * A request on a token is counted against its subject, not the subject's address. A decoy's
 * address is synthetic, so keying a continuation on it would give a decoy a fresh bucket
 * where a real account shares the one `/login` or `/registration/register` spent, and the
 * rate-limit headers would tell them apart.
 */
function subjectKey(req: Request) {
  const id = (req as AuthenticatedRequest).user?.id;

  return id ? `subject:${id}` : null;
}

function getMagicLinkIdentityKey(req: Request) {
  const subject = subjectKey(req);
  if (subject) return subject;

  const body = req.body as { email?: unknown } | undefined;
  const query = req.query as { email?: unknown } | undefined;
  const email =
    (typeof body?.email === 'string' ? body.email : undefined) ??
    (typeof query?.email === 'string' ? query.email : undefined);

  if (email) {
    return `email:${email.toLowerCase()}`;
  }

  return `ip:${clientAddressKey(req)}`;
}

function getOtpIdentityKey(req: Request) {
  const subject = subjectKey(req);
  if (subject) return subject;

  const body = req.body as { email?: unknown; phone?: unknown } | undefined;
  const email = typeof body?.email === 'string' ? body.email : undefined;
  const phone = typeof body?.phone === 'string' ? body.phone : undefined;

  if (email) {
    return `email:${email.toLowerCase()}`;
  }

  if (phone) {
    return `phone:${phone}`;
  }

  return `ip:${clientAddressKey(req)}`;
}

// Scopes an identifier's key to the attempt carrying the request, so one attempt cannot
// spend another's allowance. The attempt is the ephemeral token's jti, which bearer auth
// has already set by the time route middleware runs. A request without one falls back to
// the requester's address.
function withAttempt(identityKey: (req: Request) => string) {
  return (req: Request) => {
    const { attemptId } = req as AuthenticatedRequest;
    const scope = attemptId ? `attempt:${attemptId}` : `ip:${clientAddressKey(req)}`;

    return `${identityKey(req)}:${scope}`;
  };
}

function getOAuthFlowKey(req: Request) {
  return [req.params?.providerId ?? 'unknown-provider', clientAddressKey(req)].join(':');
}

const dynamicLimiter = rateLimit({
  windowMs: 1 * 60 * 1000,
  limit: getConfiguredRateLimit,
  standardHeaders: true,
  legacyHeaders: false,
  skip: rateLimitsDisabled,
  message: TOO_MANY_REQUESTS_BODY,
});

/**
 * The per-flow limiters read their values from `flow_rate_limits` in system
 * config rather than carrying constants, because the right per-IP value differs
 * by audience: mobile carriers put thousands of subscribers behind one address,
 * so a limit that never troubles a web audience refuses a mobile one.
 *
 * `express-rate-limit` takes the limit as a function but the window only as a
 * number, so one limiter is built per configured window and kept. Changing the
 * window starts fresh counters; changing a limit takes effect on the next hit.
 */
type FlowRateLimits = NonNullable<Awaited<ReturnType<typeof getSystemConfig>>['flow_rate_limits']>;

async function getFlowRateLimits(): Promise<FlowRateLimits> {
  const { flow_rate_limits } = await getSystemConfig();

  return flow_rate_limits ?? DefaultFlowRateLimits;
}

function createFlowLimiter(
  pick: (limits: FlowRateLimits) => number,
  keyGenerator?: (req: Request) => string,
) {
  const byWindow = new Map<number, RateLimitRequestHandler>();

  return async function flowLimiter(req: Request, res: Response, next: NextFunction) {
    const windowMs = (await getFlowRateLimits()).windowSeconds * 1000;

    let limiter = byWindow.get(windowMs);
    if (!limiter) {
      limiter = rateLimit({
        windowMs,
        limit: async () => pick(await getFlowRateLimits()),
        ...(keyGenerator ? { keyGenerator } : {}),
        standardHeaders: true,
        legacyHeaders: false,
        skip: rateLimitsDisabled,
        message: TOO_MANY_REQUESTS_BODY,
      });
      byWindow.set(windowMs, limiter);
    }

    return limiter(req, res, next);
  };
}

/**
 * `perIdentity` is enforced per attempt. Across every attempt for one identifier the cap
 * is this many times `perIdentity`, so minting fresh attempts still cannot message an
 * address without bound, while a stranger has to drive several attempts' worth of
 * requests before the owner is refused. A multiple rather than its own config value,
 * because `flow_rate_limits` is a shared schema and a new key there needs a types release.
 */
export const IDENTIFIER_ATTEMPT_MULTIPLIER = 4;

function createIdentityLimiter(
  pick: (limits: FlowRateLimits) => number,
  identityKey: (req: Request) => string,
) {
  const perAttempt = createFlowLimiter(pick, withAttempt(identityKey));
  const perIdentifier = createFlowLimiter(
    (limits) => pick(limits) * IDENTIFIER_ATTEMPT_MULTIPLIER,
    identityKey,
  );

  return function identityLimiter(req: Request, res: Response, next: NextFunction) {
    return perAttempt(req, res, (error?: unknown) =>
      error ? next(error) : perIdentifier(req, res, next),
    );
  };
}

const magicLinkIpCachedLimiter = createFlowLimiter((limits) => limits.magicLink.perIp);
const magicLinkIdentityCachedLimiter = createIdentityLimiter(
  (limits) => limits.magicLink.perIdentity,
  getMagicLinkIdentityKey,
);
const otpIpCachedLimiter = createFlowLimiter((limits) => limits.otp.perIp);
const otpIdentityCachedLimiter = createIdentityLimiter(
  (limits) => limits.otp.perIdentity,
  getOtpIdentityKey,
);
const oauthIpCachedLimiter = createFlowLimiter((limits) => limits.oauth.perIp);
const oauthProviderCachedLimiter = createFlowLimiter(
  (limits) => limits.oauth.perProvider,
  getOAuthFlowKey,
);

export function dynamicRateLimit(req: Request, res: Response, next: NextFunction) {
  return dynamicLimiter(req, res, next);
}

export function magicLinkIpLimiter(req: Request, res: Response, next: NextFunction) {
  return magicLinkIpCachedLimiter(req, res, next);
}

export function magicLinkEmailLimiter(req: Request, res: Response, next: NextFunction) {
  return magicLinkIdentityCachedLimiter(req, res, next);
}

export function otpIpLimiter(req: Request, res: Response, next: NextFunction) {
  return otpIpCachedLimiter(req, res, next);
}

export function otpIdentityLimiter(req: Request, res: Response, next: NextFunction) {
  return otpIdentityCachedLimiter(req, res, next);
}

export function oauthIpLimiter(req: Request, res: Response, next: NextFunction) {
  return oauthIpCachedLimiter(req, res, next);
}

export function oauthProviderLimiter(req: Request, res: Response, next: NextFunction) {
  return oauthProviderCachedLimiter(req, res, next);
}

// Not one of the shared `flow_rate_limits` keys, because a new key there needs a types
// release. A client exchanges once per sign-in, so this is well above any real traffic.
const SESSION_EXCHANGES_PER_WINDOW_PER_ADDRESS = 30;

const sessionExchangeCachedLimiter = createFlowLimiter(
  () => SESSION_EXCHANGES_PER_WINDOW_PER_ADDRESS,
);

export function sessionExchangeLimiter(req: Request, res: Response, next: NextFunction) {
  return sessionExchangeCachedLimiter(req, res, next);
}

// Per attempt only, with no cap across one account's attempts. A pre-auth token comes from an
// address alone, so an account-wide cap is one a stranger can spend to lock the owner out of the
// sign-in. A client polls a magic link every few seconds for as long as the link lives (fifteen
// minutes); a passkey sign-in starts and finishes once, with retries for a cancelled prompt.
const MAGIC_LINK_CHECKS_PER_WINDOW_PER_ATTEMPT = 300;
const WEBAUTHN_LOGINS_PER_WINDOW_PER_ATTEMPT = 10;
// What bounds a caller minting fresh attempts. A multiple of the configured OTP per-address
// limit, so a deployment that raised that for a carrier NAT raises this with it.
export const WEBAUTHN_ADDRESS_MULTIPLIER = 10;

function getSubjectOrAddressKey(req: Request) {
  return subjectKey(req) ?? `ip:${clientAddressKey(req)}`;
}

const magicLinkCheckCachedLimiter = createFlowLimiter(
  () => MAGIC_LINK_CHECKS_PER_WINDOW_PER_ATTEMPT,
  withAttempt(getSubjectOrAddressKey),
);
const webauthnLoginIpCachedLimiter = createFlowLimiter(
  (limits) => limits.otp.perIp * WEBAUTHN_ADDRESS_MULTIPLIER,
);
const webauthnLoginIdentityCachedLimiter = createFlowLimiter(
  () => WEBAUTHN_LOGINS_PER_WINDOW_PER_ATTEMPT,
  withAttempt(getSubjectOrAddressKey),
);

export function magicLinkCheckLimiter(req: Request, res: Response, next: NextFunction) {
  return magicLinkCheckCachedLimiter(req, res, next);
}

export function webauthnLoginIpLimiter(req: Request, res: Response, next: NextFunction) {
  return webauthnLoginIpCachedLimiter(req, res, next);
}

export function webauthnLoginIdentityLimiter(req: Request, res: Response, next: NextFunction) {
  return webauthnLoginIdentityCachedLimiter(req, res, next);
}

// Keyed on the number a code is sent to. Each account and attempt has its own allowance, so
// without this many accounts could each send codes to one stranger's phone.
function getTargetPhoneKey(req: Request) {
  const body = req.body as { phone?: unknown } | undefined;
  const phone = typeof body?.phone === 'string' ? normalizePhoneNumber(body.phone) : null;

  return phone ? `phone:${phone}` : `ip:${clientAddressKey(req)}`;
}

const otpPhoneTargetCachedLimiter = createFlowLimiter(
  (limits) => limits.otp.perIdentity * IDENTIFIER_ATTEMPT_MULTIPLIER,
  getTargetPhoneKey,
);

export function otpPhoneTargetLimiter(req: Request, res: Response, next: NextFunction) {
  return otpPhoneTargetCachedLimiter(req, res, next);
}
