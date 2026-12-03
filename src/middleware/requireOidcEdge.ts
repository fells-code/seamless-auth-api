/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { NextFunction, Request, RequestHandler, Response } from 'express';
import rateLimit, { ipKeyGenerator } from 'express-rate-limit';

import { getSystemConfig } from '../config/getSystemConfig.js';
import { validateOidcEdgeServiceToken } from './authenticateServiceToken.js';
import { rateLimitsDisabled } from './rateLimitsDisabled.js';
import { TOO_MANY_REQUESTS_BODY } from './tooManyRequests.js';
import { extractServiceToken, SERVICE_TOKEN_HEADER } from './trustedClientContext.js';

export const OIDC_EDGE_SECURITY_SCHEME = 'serviceToken';

export type SecuritySchemeAwareHandler = RequestHandler & { seamlessSecurityScheme?: string };

async function oidcEdgeGuard(req: Request, res: Response, next: NextFunction) {
  // Checked before the token, with the same body as an unmatched route, so a disabled
  // provider is indistinguishable from an API that predates it to anyone (ADR 0001, D13).
  const { oidc_provider_enabled, oidc_issuer } = await getSystemConfig();
  if (!oidc_provider_enabled || !oidc_issuer) {
    return res.status(404).json({ error: 'Not Found' });
  }

  const token = extractServiceToken(req.get(SERVICE_TOKEN_HEADER) ?? undefined);
  const decoded = token ? await validateOidcEdgeServiceToken(token, { logInvalid: true }) : null;

  if (!decoded?.sub || decoded.iss !== 'seamless-portal-api' || decoded.aud !== 'seamless-auth') {
    return res.status(401).json({ error: 'invalid_service_token' });
  }

  return next();
}

/**
 * The only way into `/oidc/*`: the provider service's own token (`SEAMLESS_OIDC_SERVICE_TOKEN`),
 * and the provider switched on. An adapter's token is refused, and these routes never serve
 * a browser or an SDK.
 */
export const requireOidcEdge = oidcEdgeGuard as SecuritySchemeAwareHandler;
requireOidcEdge.seamlessSecurityScheme = OIDC_EDGE_SECURITY_SCHEME;

// Fixed ceilings rather than config keys: they exist so a misbehaving edge cannot flood the
// store, and a correct one at sign-in rates stays far below them.
const PAYLOAD_WRITES_PER_MINUTE_PER_MODEL = 6000;
const SIGNATURES_PER_MINUTE = 3000;
const EVENTS_PER_MINUTE = 3000;

// One end client may take a fifth of each ceiling, so no single one can spend it for the rest.
const CLIENT_SHARE = 5;

function trustedClientKey(req: Request): string | null {
  const address = (req as Request & { trustedClientIp?: string }).trustedClientIp;

  return address ? ipKeyGenerator(address) : null;
}

function limiter(
  limit: number,
  key: (req: Request) => string,
  skip: (req: Request) => boolean = rateLimitsDisabled,
) {
  return rateLimit({
    windowMs: 60 * 1000,
    limit,
    keyGenerator: key,
    standardHeaders: true,
    legacyHeaders: false,
    skip,
    message: TOO_MANY_REQUESTS_BODY,
  });
}

/**
 * A ceiling for each end client ahead of the shared one. The edge names the client with
 * `x-seamless-client-ip`, which `applyTrustedClientContext` honours only beside a valid
 * service token. A call that names none (an edge that predates this, or work outside a
 * browser request) meets the shared ceiling alone.
 */
function perClientThenShared(limit: number, scope: (req: Request) => string): RequestHandler[] {
  return [
    limiter(
      Math.ceil(limit / CLIENT_SHARE),
      (req) => `${scope(req)}:client:${trustedClientKey(req)}`,
      (req) => rateLimitsDisabled() || trustedClientKey(req) === null,
    ),
    limiter(limit, scope),
  ];
}

// Each refused signature and each event writes an audit row.
export const oidcSignLimiters = perClientThenShared(SIGNATURES_PER_MINUTE, () => 'oidc-sign');
export const oidcEventLimiters = perClientThenShared(EVENTS_PER_MINUTE, () => 'oidc-events');

export const oidcPayloadWriteLimiters = perClientThenShared(
  PAYLOAD_WRITES_PER_MINUTE_PER_MODEL,
  (req) => `oidc-payload:${String(req.params.model)}`,
);
