/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { createHash, createHmac, randomBytes, timingSafeEqual } from 'crypto';
import { createRemoteJWKSet, customFetch, type JWTPayload, jwtVerify } from 'jose';

import { authSecret } from '../config/authSecrets.js';
import { getSystemConfig } from '../config/getSystemConfig.js';
import {
  clientSecretEnvProblem,
  OAuthProviderPolicyError,
  oauthProviderProblems,
  providerFetch,
} from '../lib/oauthProviderPolicy.js';
import { withOwnerAdminRole } from '../lib/ownerAdmin.js';
import { allowedRedirect } from '../lib/redirectAllowlist.js';
import { checkSecretHost } from '../lib/secretHostPins.js';
import { OAuthIdentity } from '../models/oauthIdentities.js';
import { UserExternalId } from '../models/userExternalIds.js';
import { User } from '../models/users.js';
import type { OAuthProviderConfig } from '../schemas/systemConfig.schema.js';
import getLogger from '../utils/logger.js';
import { discardOtherAttemptsCodes, withLockedUser } from './accountClaim.js';
import { normalizeLoginPolicy } from './loginPolicyService.js';
import { discoverOAuthEndpoints } from './oauthDiscovery.js';
import { claimOAuthStateUse } from './oidcPayloadStore.js';
import { findOrganizationsRetiringOAuthProvider } from './organizationService.js';

const logger = getLogger('oauthService');

const STATE_TTL_MS = 10 * 60 * 1000;

export type PublicOAuthProvider = {
  id: string;
  name: string;
  scopes: string[];
};

/** A provider with the endpoints a sign-in needs, read from its issuer where not configured. */
export type ResolvedOAuthProvider = OAuthProviderConfig & {
  authorizationUrl: string;
  tokenUrl: string;
};

export type OAuthStatePayload = {
  providerId: string;
  redirectUri: string;
  returnTo?: string;
  nonce: string;
  /** SHA-256 of the binding returned to the client that started the sign-in. */
  bindingHash?: string;
  createdAt: number;
};

export type OAuthStateRefusal =
  'invalid_state' | 'state_binding_missing' | 'state_binding_mismatch';

export type ConsumedOAuthState =
  { ok: true; payload: OAuthStatePayload } | { ok: false; reason: OAuthStateRefusal };

export type OAuthProfile = {
  subject: string;
  email: string;
  emailVerified?: boolean;
  /** Only set from a verified ID token, for a provider that links imported users. */
  externalId?: string;
  name?: string;
  raw: Record<string, unknown>;
};

export type OAuthProfileErrorCode =
  | 'oauth_missing_subject'
  | 'oauth_missing_email'
  | 'oauth_email_not_verified'
  | 'oauth_invalid_id_token';

// Curated, user-actionable profile failures. The controller forwards the code
// to the caller; every other failure stays a bare Error and returns generic.
export class OAuthProfileError extends Error {
  readonly code: OAuthProfileErrorCode;

  constructor(code: OAuthProfileErrorCode, message: string) {
    super(message);
    this.name = 'OAuthProfileError';
    this.code = code;
  }
}

/**
 * The client asked for a redirect the provider config does not allow. The message names
 * the scheme and host only: the rest of the value is whatever the caller sent.
 */
export class OAuthRedirectNotAllowedError extends Error {
  constructor(requestedRedirectUri: string) {
    let target = 'an unparsable value';
    try {
      const url = new URL(requestedRedirectUri);
      target = `${url.protocol}//${url.host}`;
    } catch {
      // Named as unparsable above.
    }
    super(`OAuth redirect URI is not allowed: ${target}`);
    this.name = 'OAuthRedirectNotAllowedError';
  }
}

export class OAuthProviderRetiredError extends Error {
  readonly code = 'oauth_provider_retired';
  readonly userId: string;
  readonly organizationIds: string[];

  constructor(userId: string, organizationIds: string[]) {
    super('This sign-in method has been retired for your organization');
    this.name = 'OAuthProviderRetiredError';
    this.userId = userId;
    this.organizationIds = organizationIds;
  }
}

/**
 * A revoked account signs in through no route, and OAuth was the one that did not check. An
 * adapter that verifies access tokens locally would accept one minted here until it expired.
 */
export class OAuthAccountRevokedError extends Error {
  readonly userId: string;

  constructor(userId: string) {
    super('This account cannot sign in');
    this.name = 'OAuthAccountRevokedError';
    this.userId = userId;
  }
}

function assertNotRevoked(user: User) {
  if (user.revoked) {
    throw new OAuthAccountRevokedError(user.id);
  }
}

async function assertProviderNotRetired(provider: OAuthProviderConfig, user: User) {
  const retiring = await findOrganizationsRetiringOAuthProvider(user.id, provider.id);

  if (retiring.length > 0) {
    throw new OAuthProviderRetiredError(
      user.id,
      retiring.map((organization) => organization.id),
    );
  }
}

function stateSecret() {
  return authSecret('OAUTH_STATE_SECRET');
}

function base64UrlEncode(value: string) {
  return Buffer.from(value, 'utf8').toString('base64url');
}

function base64UrlDecode(value: string) {
  return Buffer.from(value, 'base64url').toString('utf8');
}

function signPayload(payload: string) {
  return createHmac('sha256', stateSecret()).update(payload).digest('base64url');
}

/**
 * The escape hatch that accepted callbacks without a binding is gone, and a deployment
 * that still sets it should hear that it no longer does anything rather than assume the
 * old clients it was set for still work.
 */
export function warnIfUnboundOAuthStateSet(env: Record<string, string | undefined> = process.env) {
  if (env.OAUTH_ALLOW_UNBOUND_STATE === undefined) return;

  logger.warn(
    'OAUTH_ALLOW_UNBOUND_STATE is set but no longer read: since v0.20 every OAuth callback must ' +
      'carry the binding from /start. Unset it, and upgrade any client older than ' +
      '@seamless-auth/client 0.7.1.',
  );
}

function pkceEnabled(provider: OAuthProviderConfig) {
  return provider.pkce !== false;
}

function sha256Base64Url(value: string) {
  return createHash('sha256').update(value).digest('base64url');
}

function safeEqual(a: string, b: string) {
  const left = Buffer.from(a);
  const right = Buffer.from(b);

  if (left.length !== right.length) return false;

  return timingSafeEqual(left, right);
}

function getJsonPathValue(input: Record<string, unknown>, path?: string) {
  if (!path) return undefined;

  return path.split('.').reduce<unknown>((current, segment) => {
    if (!current || typeof current !== 'object') return undefined;
    return (current as Record<string, unknown>)[segment];
  }, input);
}

function normalizeEmail(value: unknown) {
  return typeof value === 'string' && value.includes('@') ? value.toLowerCase() : null;
}

function providerRedirectAllowlist(provider: OAuthProviderConfig) {
  return Array.from(
    new Set([
      ...(provider.redirectUris ?? []),
      ...(provider.redirectUri ? [provider.redirectUri] : []),
    ]),
  );
}

export async function getEnabledOAuthProviders() {
  const config = await getSystemConfig();

  // Through the normalized policy rather than the raw list, so phishing-resistant-only
  // mode switches every provider off along with the other non-passkey methods.
  if (
    !normalizeLoginPolicy(config as unknown as Record<string, unknown>).loginMethods.includes(
      'oauth',
    )
  ) {
    return [];
  }

  return config.oauth_providers.filter((provider) => provider.enabled);
}

export function serializeOAuthProvider(provider: OAuthProviderConfig): PublicOAuthProvider {
  return {
    id: provider.id,
    name: provider.name,
    scopes: provider.scopes ?? [],
  };
}

export async function getOAuthProvider(providerId: string) {
  const providers = await getEnabledOAuthProviders();
  return providers.find((provider) => provider.id === providerId) ?? null;
}

function needsDiscovery(provider: OAuthProviderConfig) {
  return !provider.authorizationUrl || !provider.tokenUrl || !provider.jwksUri;
}

/**
 * Fills the endpoints a provider left out from its issuer's discovery document, which is
 * cached. The URL fetched is the stored issuer's, never one from a request, and what comes
 * back is held to the same policy as endpoints an administrator types. A provider that
 * names every endpoint is returned as it is, without a request. `refresh` skips the cache.
 */
export async function resolveOAuthProvider(
  provider: OAuthProviderConfig,
  { refresh = false }: { refresh?: boolean } = {},
): Promise<ResolvedOAuthProvider> {
  let resolved: OAuthProviderConfig = provider;

  if (provider.issuer && (refresh || needsDiscovery(provider))) {
    const discovered = await discoverOAuthEndpoints(provider.issuer, { refresh });

    resolved = {
      ...provider,
      issuer: discovered.issuer,
      authorizationUrl: provider.authorizationUrl ?? discovered.authorizationUrl,
      tokenUrl: provider.tokenUrl ?? discovered.tokenUrl,
      userInfoUrl: provider.userInfoUrl ?? discovered.userInfoUrl,
      jwksUri: provider.jwksUri ?? discovered.jwksUri,
    };
  }

  const problems = oauthProviderProblems(resolved);

  if (problems.length || !resolved.authorizationUrl || !resolved.tokenUrl) {
    throw new OAuthProviderPolicyError(
      `OAuth provider ${provider.id} is not usable: ${problems.join('; ') || 'missing endpoints'}`,
    );
  }

  return resolved as ResolvedOAuthProvider;
}

export async function resolveOAuthRedirectUri(
  provider: OAuthProviderConfig,
  requestedRedirectUri?: string,
) {
  const config = await getSystemConfig();
  const providerAllowlist = providerRedirectAllowlist(provider);

  if (requestedRedirectUri) {
    if (!allowedRedirect(requestedRedirectUri, providerAllowlist, config.origins)) {
      throw new OAuthRedirectNotAllowedError(requestedRedirectUri);
    }

    return requestedRedirectUri;
  }

  if (provider.redirectUri) {
    return provider.redirectUri;
  }

  return `${config.origins[0].replace(/\/$/, '')}/oauth/callback`;
}

/**
 * The signed state, the payload that went into it, and the binding.
 *
 * The payload too, because the caller needs the nonce and the rest of it to build the
 * authorization URL. Returning only the string meant verifying it back immediately:
 * a second HMAC, a decode, a parse and a re-check of fields the caller had just set.
 *
 * The binding goes only to the client that asked to start, never to the provider, and
 * the callback must present it. The state alone travels through the provider and the
 * browser's address bar, so without the binding anyone holding a state and its code
 * could finish the sign-in in another browser and sign that browser in to their
 * account (login CSRF, RFC 9700 section 4.7). The PKCE verifier is derived from the
 * payload, so PKCE does not bind the flow to a client by itself.
 */
export function createOAuthState(
  payload: Omit<OAuthStatePayload, 'createdAt' | 'nonce' | 'bindingHash'>,
): {
  state: string;
  payload: OAuthStatePayload;
  binding: string;
} {
  const binding = randomBytes(32).toString('base64url');
  const statePayload: OAuthStatePayload = {
    ...payload,
    nonce: randomBytes(16).toString('base64url'),
    bindingHash: sha256Base64Url(binding),
    createdAt: Date.now(),
  };
  const encodedPayload = base64UrlEncode(JSON.stringify(statePayload));
  const signature = signPayload(encodedPayload);

  return { state: `${encodedPayload}.${signature}`, payload: statePayload, binding };
}

export function verifyOAuthState(state: string, providerId: string): OAuthStatePayload | null {
  const segments = state.split('.');

  // Anything after a second dot would ride along unverified and make one signed state look
  // like many to the replay check.
  if (segments.length !== 2) return null;

  const [encodedPayload, signature] = segments;

  if (!encodedPayload || !signature) return null;
  if (!safeEqual(signPayload(encodedPayload), signature)) return null;

  let payload: OAuthStatePayload;

  try {
    payload = JSON.parse(base64UrlDecode(encodedPayload)) as OAuthStatePayload;
  } catch {
    return null;
  }

  if (payload.providerId !== providerId) return null;
  if (typeof payload.redirectUri !== 'string') return null;
  if (typeof payload.createdAt !== 'number') return null;
  if (Date.now() - payload.createdAt > STATE_TTL_MS) return null;

  return payload;
}

function checkOAuthStateBinding(
  payload: OAuthStatePayload,
  binding: string | undefined,
): OAuthStateRefusal | null {
  if (!binding) return 'state_binding_missing';

  if (typeof payload.bindingHash !== 'string') return 'state_binding_mismatch';

  return safeEqual(sha256Base64Url(binding), payload.bindingHash) ? null : 'state_binding_mismatch';
}

/**
 * Checked before the replay cache records the state, so a callback presenting the
 * wrong binding cannot use up a state its rightful client has yet to finish.
 */
export async function consumeOAuthState(
  state: string,
  providerId: string,
  binding?: string,
): Promise<ConsumedOAuthState> {
  const payload = verifyOAuthState(state, providerId);

  if (!payload) return { ok: false, reason: 'invalid_state' };

  const refusal = checkOAuthStateBinding(payload, binding);

  if (refusal) return { ok: false, reason: refusal };

  // The signature already identifies the state: it covers the payload's random nonce, and
  // verification accepted only its canonical form, so it serves as the replay key as is.
  const signature = state.split('.')[1];
  const firstUse = await claimOAuthStateUse(signature, new Date(payload.createdAt + STATE_TTL_MS));

  if (!firstUse) return { ok: false, reason: 'invalid_state' };

  return { ok: true, payload };
}

export function createOAuthPkceCodeVerifier(
  provider: OAuthProviderConfig,
  payload: OAuthStatePayload,
) {
  if (!pkceEnabled(provider)) return undefined;

  return createHmac('sha256', stateSecret())
    .update(
      JSON.stringify([
        'oauth-pkce-v1',
        provider.id,
        payload.providerId,
        payload.redirectUri,
        payload.nonce,
        payload.createdAt,
      ]),
    )
    .digest('base64url');
}

export function createOAuthPkceCodeChallenge(
  provider: OAuthProviderConfig,
  payload: OAuthStatePayload,
) {
  const verifier = createOAuthPkceCodeVerifier(provider, payload);

  return verifier ? sha256Base64Url(verifier) : undefined;
}

export function buildOAuthAuthorizationUrl({
  provider,
  redirectUri,
  state,
  nonce,
  codeChallenge,
}: {
  provider: ResolvedOAuthProvider;
  redirectUri: string;
  state: string;
  nonce?: string;
  codeChallenge?: string;
}) {
  const url = new URL(provider.authorizationUrl);

  // Sent to the browser, which navigates to it: anything but http(s) would run there.
  if (url.protocol !== 'https:' && url.protocol !== 'http:') {
    throw new OAuthProviderPolicyError('OAuth authorizationUrl must use https');
  }

  if (process.env.NODE_ENV === 'production' && url.protocol !== 'https:') {
    throw new OAuthProviderPolicyError('OAuth authorizationUrl must use https');
  }

  url.searchParams.set('response_type', 'code');
  url.searchParams.set('client_id', provider.clientId);
  url.searchParams.set('redirect_uri', redirectUri);
  url.searchParams.set('state', state);

  if (provider.scopes.length) {
    url.searchParams.set('scope', provider.scopes.join(' '));
  }

  if (nonce && (provider.scopes.includes('openid') || isOidcProvider(provider))) {
    url.searchParams.set('nonce', nonce);
  }

  if (codeChallenge) {
    url.searchParams.set('code_challenge', codeChallenge);
    url.searchParams.set('code_challenge_method', 'S256');
  }

  return url.toString();
}

export async function exchangeOAuthCode(args: {
  provider: ResolvedOAuthProvider;
  code: string;
  redirectUri: string;
  codeVerifier?: string;
}) {
  return (await exchangeOAuthTokens(args)).accessToken;
}

export async function exchangeOAuthTokens({
  provider,
  code,
  redirectUri,
  codeVerifier,
}: {
  provider: ResolvedOAuthProvider;
  code: string;
  redirectUri: string;
  codeVerifier?: string;
}) {
  const secretProblem = clientSecretEnvProblem(provider.clientSecretEnv);
  if (secretProblem) {
    throw new OAuthProviderPolicyError(secretProblem);
  }

  // The token endpoint may come from discovery, so the pin is checked against the URL in use.
  const pinProblem = checkSecretHost(provider.clientSecretEnv, new URL(provider.tokenUrl).hostname);
  if (pinProblem) {
    throw new OAuthProviderPolicyError(pinProblem);
  }

  const clientSecret = process.env[provider.clientSecretEnv];

  if (!clientSecret) {
    throw new Error(`OAuth client secret env "${provider.clientSecretEnv}" is not configured`);
  }

  const body = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    redirect_uri: redirectUri,
    client_id: provider.clientId,
    client_secret: clientSecret,
  });

  if (codeVerifier) {
    body.set('code_verifier', codeVerifier);
  }

  const response = await providerFetch(provider.tokenUrl, {
    method: 'POST',
    headers: {
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body,
  });

  if (!response.ok) {
    throw new Error(`OAuth token exchange failed with status ${response.status}`);
  }

  const tokenResponse = (await response.json()) as Record<string, unknown>;
  const accessToken = tokenResponse.access_token;

  if (typeof accessToken !== 'string' || !accessToken) {
    throw new Error('OAuth token response did not include an access token');
  }

  const idToken = tokenResponse.id_token;

  return {
    accessToken,
    ...(typeof idToken === 'string' && idToken ? { idToken } : {}),
  };
}

/** A provider configured for OpenID Connect: its profile comes from a verified ID token. */
export function isOidcProvider(provider: OAuthProviderConfig) {
  return Boolean(provider.issuer || provider.jwksUri);
}

const jwksByUri = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function remoteJwks(uri: string) {
  let jwks = jwksByUri.get(uri);
  if (!jwks) {
    jwks = createRemoteJWKSet(new URL(uri), {
      [customFetch]: (url, options) =>
        providerFetch(url, {
          headers: options.headers,
          method: options.method,
          signal: options.signal,
        }),
    });
    jwksByUri.set(uri, jwks);
  }
  return jwks;
}

/** Drops the cached key set, so the next verification fetches the provider's keys again. */
export function forgetOAuthProviderKeys(uri: string) {
  jwksByUri.delete(uri);
}

// Asymmetric only. A symmetric algorithm would verify against a key the provider
// shares with every client, and `none` verifies nothing.
const ID_TOKEN_ALGORITHMS = [
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
];

/**
 * Verifies an OpenID Connect ID token and returns its claims: signature against the
 * provider's published keys, issuer, audience (this client), expiry, and the nonce
 * bound into the signed OAuth state, so a token issued for another sign-in cannot be
 * replayed into this one.
 */
export async function verifyOAuthIdToken(
  provider: OAuthProviderConfig,
  idToken: string | undefined,
  nonce: string,
): Promise<JWTPayload> {
  if (!provider.issuer || !provider.jwksUri) {
    throw new Error('OpenID Connect provider needs both issuer and jwksUri');
  }
  if (!idToken) {
    throw new OAuthProfileError('oauth_invalid_id_token', 'OAuth token response had no ID token');
  }

  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(idToken, remoteJwks(provider.jwksUri), {
      issuer: provider.issuer,
      audience: provider.clientId,
      algorithms: ID_TOKEN_ALGORITHMS,
      clockTolerance: 60,
      requiredClaims: ['exp', 'iat', 'sub'],
    }));
  } catch (error) {
    logger.warn(`OAuth ID token from ${provider.id} failed verification: ${error}`);
    throw new OAuthProfileError('oauth_invalid_id_token', 'OAuth ID token could not be verified');
  }

  // OpenID Connect Core 3.1.3.7: with more than one audience, the authorized party
  // has to be this client.
  if (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== provider.clientId) {
    throw new OAuthProfileError('oauth_invalid_id_token', 'OAuth ID token could not be verified');
  }

  if (typeof payload.nonce !== 'string' || !safeEqual(payload.nonce, nonce)) {
    throw new OAuthProfileError('oauth_invalid_id_token', 'OAuth ID token nonce does not match');
  }

  return payload;
}

/** The profile carried by a verified ID token, including the imported-user link claim. */
export function oauthProfileFromIdToken(
  provider: OAuthProviderConfig,
  claims: JWTPayload,
): OAuthProfile {
  const raw = claims as Record<string, unknown>;
  const profile = parseOAuthProfile(provider, raw);

  if (provider.externalIdSource && provider.externalIdJsonPath) {
    const externalId = getJsonPathValue(raw, provider.externalIdJsonPath);
    if (typeof externalId === 'string' || typeof externalId === 'number') {
      return { ...profile, externalId: String(externalId) };
    }
  }

  return profile;
}

/**
 * GitHub's `/user` reports the public profile email, which may be absent and never
 * says whether it is verified. The verification status lives at `/user/emails`
 * (scope `user:email`), so a GitHub provider is recognised by its userinfo endpoint
 * and asked there. Covers github.com and GitHub Enterprise Server (`/api/v3/user`).
 */
function githubEmailsUrl(userInfoUrl: string): string | null {
  let url: URL;
  try {
    url = new URL(userInfoUrl);
  } catch {
    return null;
  }

  const path = url.pathname.replace(/\/+$/, '');
  const isGitHub =
    (url.hostname === 'api.github.com' && path === '/user') || path.endsWith('/api/v3/user');

  return isGitHub ? `${url.origin}${path}/emails` : null;
}

type GitHubEmail = { email?: unknown; primary?: unknown; verified?: unknown };

/**
 * The verified address GitHub vouches for: the profile's own email when GitHub lists
 * it as verified, otherwise the primary verified one. Null when there is none, or the
 * list could not be read (for example the token lacks `user:email`), which leaves the
 * profile unverified rather than failing the sign-in outright.
 */
async function fetchGitHubVerifiedEmail(
  emailsUrl: string,
  accessToken: string,
  profileEmail: string | null,
): Promise<string | null> {
  const response = await providerFetch(emailsUrl, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (!response.ok) {
    logger.warn(`GitHub email list fetch failed with status ${response.status}`);
    return null;
  }

  const list = (await response.json()) as unknown;
  if (!Array.isArray(list)) return null;

  const verified = (list as GitHubEmail[]).filter(
    (entry) => entry.verified === true && typeof entry.email === 'string',
  );
  const match = (candidate: GitHubEmail) => normalizeEmail(candidate.email);

  return (
    (profileEmail && verified.map(match).find((email) => email === profileEmail)) ||
    verified.filter((entry) => entry.primary === true).map(match)[0] ||
    null
  );
}

export async function fetchOAuthProfile(provider: OAuthProviderConfig, accessToken: string) {
  if (!provider.userInfoUrl) {
    throw new OAuthProviderPolicyError(`OAuth provider ${provider.id} has no userinfo endpoint`);
  }

  const response = await providerFetch(provider.userInfoUrl, {
    method: 'GET',
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${accessToken}`,
    },
  });

  if (!response.ok) {
    throw new Error(`OAuth profile fetch failed with status ${response.status}`);
  }

  const raw = (await response.json()) as Record<string, unknown>;
  let email = normalizeEmail(getJsonPathValue(raw, provider.emailJsonPath));
  let emailVerifiedValue = getJsonPathValue(raw, provider.emailVerifiedJsonPath);

  const emailsUrl = githubEmailsUrl(provider.userInfoUrl);
  if (emailsUrl) {
    const verifiedEmail = await fetchGitHubVerifiedEmail(emailsUrl, accessToken, email);
    if (verifiedEmail) {
      email = verifiedEmail;
      emailVerifiedValue = true;
    }
  }

  return parseOAuthProfile(provider, raw, { email, emailVerifiedValue });
}

function parseOAuthProfile(
  provider: OAuthProviderConfig,
  raw: Record<string, unknown>,
  overrides: { email?: string | null; emailVerifiedValue?: unknown } = {},
): OAuthProfile {
  const subject = getJsonPathValue(raw, provider.subjectJsonPath);
  const email =
    'email' in overrides
      ? overrides.email
      : normalizeEmail(getJsonPathValue(raw, provider.emailJsonPath));
  const emailVerifiedValue =
    'emailVerifiedValue' in overrides
      ? overrides.emailVerifiedValue
      : getJsonPathValue(raw, provider.emailVerifiedJsonPath);
  const name = getJsonPathValue(raw, provider.nameJsonPath);

  if (typeof subject !== 'string' && typeof subject !== 'number') {
    throw new OAuthProfileError(
      'oauth_missing_subject',
      'OAuth profile did not include a provider subject',
    );
  }

  if (!email) {
    throw new OAuthProfileError(
      'oauth_missing_email',
      'OAuth profile did not include an email address',
    );
  }

  const emailVerified =
    typeof emailVerifiedValue === 'boolean'
      ? emailVerifiedValue
      : typeof emailVerifiedValue === 'string'
        ? emailVerifiedValue.toLowerCase() === 'true'
        : undefined;

  if (emailVerified === false || (provider.requireEmailVerified && emailVerified !== true)) {
    throw new OAuthProfileError('oauth_email_not_verified', 'OAuth profile email is not verified');
  }

  return {
    subject: String(subject),
    email,
    ...(emailVerified === undefined ? {} : { emailVerified }),
    ...(typeof name === 'string' ? { name } : {}),
    raw,
  } satisfies OAuthProfile;
}

/**
 * Marks an account that had never proven its address as claimed by the person the
 * provider just authenticated. Anyone can create an unverified account from an address
 * alone and verify a phone on it, so a phone verified before this point was proven by
 * someone other than the owner and must not survive as a login factor. An unverified
 * phone (an imported one) is kept.
 */
async function claimUnverifiedAccount(user: User, emailVerified: boolean) {
  await withLockedUser(user, async (locked, transaction) => {
    if (locked.verified) return false;

    await discardOtherAttemptsCodes(locked, null, transaction);

    locked.verified = true;
    if (emailVerified) locked.emailVerified = true;
    locked.phoneVerifiedAttemptId = null;
    if (locked.phoneVerified) {
      locked.phone = null;
      locked.phoneVerified = false;
    }
    return true;
  });
}

async function linkOAuthIdentity(provider: OAuthProviderConfig, profile: OAuthProfile, user: User) {
  await OAuthIdentity.findOrCreate({
    where: {
      providerId: provider.id,
      providerSubject: profile.subject,
    },
    defaults: {
      userId: user.id,
      providerId: provider.id,
      providerSubject: profile.subject,
      email: profile.email,
      profile: {
        email: profile.email,
        name: profile.name ?? null,
      },
    },
  });
}

export async function resolveOAuthUser(provider: OAuthProviderConfig, profile: OAuthProfile) {
  const existingIdentity = await OAuthIdentity.findOne({
    where: {
      providerId: provider.id,
      providerSubject: profile.subject,
    },
  });

  if (existingIdentity) {
    const user = await User.findByPk(existingIdentity.userId);
    if (user) {
      assertNotRevoked(user);
      await assertProviderNotRetired(provider, user);
      return user;
    }
  }

  // A user imported from this provider's own directory is matched on the id the
  // directory gave them, read from a verified ID token, not on an email that directory
  // lets its administrators edit. `externalId` is only ever set from a verified token.
  if (provider.externalIdSource && profile.externalId) {
    const link = await UserExternalId.findOne({
      where: { source: provider.externalIdSource, externalId: profile.externalId },
    });
    const imported = link ? await User.findByPk(link.userId) : null;

    if (imported) {
      // Before claiming or linking, so a refused sign-in leaves the account as it was.
      assertNotRevoked(imported);
      await assertProviderNotRetired(provider, imported);
      await claimUnverifiedAccount(imported, profile.emailVerified === true);
      await linkOAuthIdentity(provider, profile, imported);
      return imported;
    }
  }

  const emailUser = await User.findOne({ where: { email: profile.email } });
  let user = emailUser;

  if (emailUser && provider.accountLinking === 'disabled') {
    return null;
  }

  if (!user && !provider.allowSignup) {
    return null;
  }

  // Past this point the email decides whose account this is, either by linking to the
  // one that holds it or by creating one for it. A provider that does not assert the
  // address is verified may be reporting a value its own tenant administrator set, so
  // trusting it would hand over the account (or the owner grant) to whoever controls
  // that tenant. `requireEmailVerified` only governed the profile fetch, and defaulted
  // off, so it is not consulted here.
  if (profile.emailVerified !== true) {
    throw new OAuthProfileError('oauth_email_not_verified', 'OAuth profile email is not verified');
  }

  if (user) {
    assertNotRevoked(user);
    await assertProviderNotRetired(provider, user);
    await claimUnverifiedAccount(user, true);
  } else {
    const config = await getSystemConfig();

    user = await User.create({
      email: profile.email,
      phone: null,
      roles: withOwnerAdminRole(
        config.default_roles ?? [],
        profile.email,
        config.available_roles ?? [],
      ),
      verified: true,
      emailVerified: true,
      phoneVerified: false,
    });
  }

  await linkOAuthIdentity(provider, profile, user);

  return user;
}
