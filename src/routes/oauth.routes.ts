/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { finishOAuthLogin, listOAuthProviders, startOAuthLogin } from '../controllers/oauth.js';
import { createRouter } from '../lib/createRouter.js';
import { oauthIpLimiter, oauthProviderLimiter } from '../middleware/rateLimit.js';
import { InternalErrorSchema } from '../schemas/generic.responses.js';
import {
  FinishOAuthLoginRequestSchema,
  OAuthProviderParamSchema,
  StartOAuthLoginRequestSchema,
} from '../schemas/oauth.requests.js';
import {
  OAuthLoginErrorResponseSchema,
  OAuthLoginSuccessResponseSchema,
  OAuthProvidersResponseSchema,
  StartOAuthLoginResponseSchema,
} from '../schemas/oauth.responses.js';

const oauthRouter = createRouter('/oauth');

oauthRouter.get(
  '/providers',
  {
    adapter: {},
    summary: 'List enabled OAuth providers',
    tags: ['OAuth'],
    schemas: {
      response: {
        200: OAuthProvidersResponseSchema,
      },
    },
  },
  listOAuthProviders,
);

oauthRouter.post(
  '/:providerId/start',
  {
    adapter: {},
    summary: 'Start OAuth login',
    tags: ['OAuth'],
    middleware: [oauthIpLimiter, oauthProviderLimiter],
    schemas: {
      params: OAuthProviderParamSchema,
      body: StartOAuthLoginRequestSchema,
      response: {
        200: StartOAuthLoginResponseSchema,
        400: InternalErrorSchema,
        404: InternalErrorSchema,
      },
    },
  },
  startOAuthLogin,
);

oauthRouter.post(
  '/:providerId/callback',
  {
    adapter: { issues: 'session' },
    summary: 'Finish OAuth login',
    description:
      "Answers 403 with `code: oauth_provider_retired` when an organization the user belongs to has retired this provider, and 403 `login_method_disabled` when the account has been revoked or has to sign in with a passkey (phishing-resistant-only mode, or the account holds a passkey and `passkey_login_fallback_enabled` is off). A success carries `nextStep: enroll_passkey` when the provider has `promptPasskeyEnrollment` set and the user has no passkey yet. A login hook can refuse the sign-in: 403 `login_denied` with the hook's `message`, or 503 `login_hook_unavailable`.",
    tags: ['OAuth'],
    middleware: [oauthIpLimiter, oauthProviderLimiter],
    schemas: {
      params: OAuthProviderParamSchema,
      body: FinishOAuthLoginRequestSchema,
      response: {
        200: OAuthLoginSuccessResponseSchema,
        400: OAuthLoginErrorResponseSchema,
        403: OAuthLoginErrorResponseSchema,
        404: InternalErrorSchema,
        503: OAuthLoginErrorResponseSchema,
      },
    },
  },
  finishOAuthLogin,
);

export default oauthRouter.router;
