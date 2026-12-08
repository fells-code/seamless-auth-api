import { createHmac } from 'crypto';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { getSystemConfig } from '../../../src/config/getSystemConfig.js';
import { OAuthIdentity } from '../../../src/models/oauthIdentities.js';
import { OneTimeCode } from '../../../src/models/oneTimeCodes.js';
import { User } from '../../../src/models/users.js';
import {
  buildOAuthAuthorizationUrl,
  consumeOAuthState,
  createOAuthPkceCodeChallenge,
  createOAuthPkceCodeVerifier,
  createOAuthState,
  exchangeOAuthCode,
  fetchOAuthProfile,
  getEnabledOAuthProviders,
  getOAuthProvider,
  resolveOAuthProvider,
  resolveOAuthRedirectUri,
  resolveOAuthUser,
  serializeOAuthProvider,
  verifyOAuthState,
  warnIfUnboundOAuthStateSet,
} from '../../../src/services/oauthService.js';
import { claimOAuthStateUse } from '../../../src/services/oidcPayloadStore.js';
import getLogger from '../../../src/utils/logger.js';

const claimedStates = new Map<string, Date>();

vi.mock('../../../src/services/oidcPayloadStore.js', () => ({
  claimOAuthStateUse: vi.fn(async (stateHash: string, expiresAt: Date) => {
    const existing = claimedStates.get(stateHash);
    if (existing && existing > new Date()) return false;
    claimedStates.set(stateHash, expiresAt);
    return true;
  }),
}));

function signState(payload: Record<string, unknown>, secret: string) {
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const signature = createHmac('sha256', secret).update(encoded).digest('base64url');
  return `${encoded}.${signature}`;
}

function withEnv(overrides: Record<string, string | undefined>, fn: () => void) {
  const previous: Record<string, string | undefined> = {};
  for (const [key, value] of Object.entries(overrides)) {
    previous[key] = process.env[key];
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  try {
    fn();
  } finally {
    for (const [key, value] of Object.entries(previous)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}
import { buildSystemConfig } from '../../factories/systemConfigFactory.js';
import { buildUser } from '../../factories/userFactory.js';

const provider = {
  id: 'google',
  name: 'Google',
  enabled: true,
  clientId: 'client-id',
  clientSecretEnv: 'GOOGLE_CLIENT_SECRET',
  authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenUrl: 'https://oauth2.googleapis.com/token',
  userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
  scopes: ['openid', 'email', 'profile'],
  redirectUris: [],
  subjectJsonPath: 'sub',
  emailJsonPath: 'email',
  emailVerifiedJsonPath: 'email_verified',
  nameJsonPath: 'name',
  allowSignup: true,
  accountLinking: 'email' as const,
  requireEmailVerified: false,
};

describe('oauthService', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    claimedStates.clear();
    vi.stubEnv('GOOGLE_CLIENT_SECRET', 'secret');
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey', 'oauth'],
        oauth_providers: [provider],
      }),
    );
  });

  it('lists only enabled providers when oauth login is enabled', async () => {
    await expect(getEnabledOAuthProviders()).resolves.toEqual([provider]);
  });

  it('creates verifiable signed state values', () => {
    const { state } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
      returnTo: 'https://app.example.com/',
    });

    expect(verifyOAuthState(state, 'google')).toEqual(
      expect.objectContaining({
        providerId: 'google',
        redirectUri: 'https://app.example.com/oauth/callback',
        returnTo: 'https://app.example.com/',
      }),
    );
    expect(verifyOAuthState(state, 'github')).toBeNull();
  });

  it('consumes OAuth state only once', async () => {
    const { state, binding } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });

    expect(await consumeOAuthState(state, 'google', binding)).toEqual({
      ok: true,
      payload: expect.objectContaining({ providerId: 'google' }),
    });
    expect(await consumeOAuthState(state, 'google', binding)).toEqual({
      ok: false,
      reason: 'invalid_state',
    });
  });

  describe('state binding', () => {
    const start = () =>
      createOAuthState({
        providerId: 'google',
        redirectUri: 'https://app.example.com/oauth/callback',
      });

    afterEach(() => {
      vi.unstubAllEnvs();
    });

    it('returns a binding and signs only its hash into the state', () => {
      const { state, binding, payload } = start();

      expect(binding).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(state).not.toContain(binding);
      expect(payload.bindingHash).toMatch(/^[A-Za-z0-9_-]{43}$/);
      expect(payload.bindingHash).not.toBe(binding);
    });

    it('refuses a callback without the binding', async () => {
      const { state } = start();

      expect(await consumeOAuthState(state, 'google')).toEqual({
        ok: false,
        reason: 'state_binding_missing',
      });
    });

    it('refuses a callback with another sign-in binding', async () => {
      const { state } = start();

      expect(await consumeOAuthState(state, 'google', 'A'.repeat(43))).toEqual({
        ok: false,
        reason: 'state_binding_mismatch',
      });
    });

    it('leaves the state usable by its own client after a refused binding', async () => {
      const { state, binding } = start();

      expect((await consumeOAuthState(state, 'google', 'not-the-binding')).ok).toBe(false);
      expect((await consumeOAuthState(state, 'google', binding)).ok).toBe(true);
    });

    it('refuses a binding for a state signed without one', async () => {
      vi.stubEnv('OAUTH_STATE_SECRET', 'explicit-secret');
      const state = signState(
        {
          providerId: 'google',
          redirectUri: 'https://app.example.com/oauth/callback',
          nonce: 'nonce',
          createdAt: Date.now(),
        },
        'explicit-secret',
      );

      expect(await consumeOAuthState(state, 'google', 'anything')).toEqual({
        ok: false,
        reason: 'state_binding_mismatch',
      });
    });

    it('refuses a callback without the binding even when the old escape hatch is set', async () => {
      vi.stubEnv('OAUTH_ALLOW_UNBOUND_STATE', 'true');
      const { state } = start();

      expect(await consumeOAuthState(state, 'google')).toEqual({
        ok: false,
        reason: 'state_binding_missing',
      });
    });

    it('warns at boot that the old escape hatch is ignored', () => {
      const logger = getLogger('oauthService');
      const warn = vi.spyOn(logger, 'warn').mockImplementation(() => logger);

      warnIfUnboundOAuthStateSet({});
      expect(warn).not.toHaveBeenCalled();

      warnIfUnboundOAuthStateSet({ OAUTH_ALLOW_UNBOUND_STATE: 'true' });
      expect(warn).toHaveBeenCalledWith(expect.stringContaining('no longer read'));
    });
  });

  it('builds provider authorization URLs', () => {
    const state = 'state';
    const url = buildOAuthAuthorizationUrl({
      provider,
      redirectUri: 'https://app.example.com/oauth/callback',
      state,
    });

    expect(url).toContain('client_id=client-id');
    expect(url).toContain('response_type=code');
    expect(url).toContain('scope=openid+email+profile');
    expect(url).toContain('state=state');
    expect(url).not.toContain('nonce=');
  });

  it('adds an OIDC nonce when one is supplied for openid scopes', () => {
    const url = buildOAuthAuthorizationUrl({
      provider,
      redirectUri: 'https://app.example.com/oauth/callback',
      state: 'state',
      nonce: 'nonce-value',
    });

    expect(url).toContain('nonce=nonce-value');
  });

  it('adds PKCE challenge parameters when supplied', () => {
    const { state } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });
    const payload = verifyOAuthState(state, 'google');

    expect(payload).not.toBeNull();

    const codeVerifier = createOAuthPkceCodeVerifier(provider, payload!);
    const codeChallenge = createOAuthPkceCodeChallenge(provider, payload!);
    const url = buildOAuthAuthorizationUrl({
      provider,
      redirectUri: 'https://app.example.com/oauth/callback',
      state,
      codeChallenge,
    });

    expect(codeVerifier).toEqual(expect.any(String));
    expect(codeChallenge).toEqual(expect.any(String));
    expect(url).toContain('code_challenge=');
    expect(url).toContain('code_challenge_method=S256');
  });

  it('rejects redirect URIs outside configured origins', async () => {
    await expect(
      resolveOAuthRedirectUri(provider, 'https://evil.example.com/oauth/callback'),
    ).rejects.toThrow('OAuth redirect URI is not allowed');
  });

  it('rejects redirect URI prefix lookalikes', async () => {
    await expect(
      resolveOAuthRedirectUri(provider, 'https://app.example.com.evil.test/oauth/callback'),
    ).rejects.toThrow('OAuth redirect URI is not allowed');
  });

  it('exchanges code and parses profile without exposing provider tokens', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ access_token: 'provider-token' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          sub: 'provider-user',
          email: 'Person@Example.com',
          email_verified: true,
          name: 'Person Example',
        }),
      });

    const token = await exchangeOAuthCode({
      provider,
      code: 'code',
      redirectUri: 'https://app.example.com/oauth/callback',
      codeVerifier: 'pkce-verifier',
    });
    const profile = await fetchOAuthProfile(provider, token);

    expect(token).toBe('provider-token');
    expect((fetchMock.mock.calls[0][1]?.body as URLSearchParams).get('code_verifier')).toBe(
      'pkce-verifier',
    );
    expect(profile).toEqual({
      subject: 'provider-user',
      email: 'person@example.com',
      emailVerified: true,
      name: 'Person Example',
      raw: {
        sub: 'provider-user',
        email: 'Person@Example.com',
        email_verified: true,
        name: 'Person Example',
      },
    });
  });

  describe('GitHub', () => {
    const github = {
      ...provider,
      id: 'github',
      userInfoUrl: 'https://api.github.com/user',
      subjectJsonPath: 'id',
    };
    const user = { id: 42, email: 'Public@Example.com', name: 'Octo' };
    const respond = (body: unknown, ok = true, status = 200) => ({
      ok,
      status,
      json: async () => body,
    });

    it('takes the verification status from /user/emails', async () => {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(respond(user))
        .mockResolvedValueOnce(
          respond([
            { email: 'primary@example.com', primary: true, verified: true },
            { email: 'public@example.com', primary: false, verified: true },
          ]),
        );
      vi.stubGlobal('fetch', fetchMock);

      const profile = await fetchOAuthProfile(github, 'gh-token');

      expect(fetchMock.mock.calls[1][0]).toBe('https://api.github.com/user/emails');
      expect(fetchMock.mock.calls[1][1].headers.Authorization).toBe('Bearer gh-token');
      expect(profile).toMatchObject({
        subject: '42',
        email: 'public@example.com',
        emailVerified: true,
      });
    });

    it('falls back to the primary verified email when the profile email is private', async () => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(respond({ ...user, email: null }))
          .mockResolvedValueOnce(
            respond([
              { email: 'old@example.com', primary: false, verified: true },
              { email: 'main@example.com', primary: true, verified: true },
            ]),
          ),
      );

      await expect(fetchOAuthProfile(github, 'gh-token')).resolves.toMatchObject({
        email: 'main@example.com',
        emailVerified: true,
      });
    });

    it('does not vouch for an address GitHub lists as unverified', async () => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(respond(user))
          .mockResolvedValueOnce(
            respond([{ email: 'public@example.com', primary: true, verified: false }]),
          ),
      );

      const profile = await fetchOAuthProfile(github, 'gh-token');

      expect(profile.email).toBe('public@example.com');
      expect(profile.emailVerified).toBeUndefined();
    });

    it('leaves the profile unverified when the email list cannot be read', async () => {
      vi.stubGlobal(
        'fetch',
        vi
          .fn()
          .mockResolvedValueOnce(respond(user))
          .mockResolvedValueOnce(respond({ message: 'Not Found' }, false, 404)),
      );

      const profile = await fetchOAuthProfile(github, 'gh-token');

      expect(profile.emailVerified).toBeUndefined();
    });

    it('recognises GitHub Enterprise Server', async () => {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(respond(user))
        .mockResolvedValueOnce(respond([{ email: 'public@example.com', verified: true }]));
      vi.stubGlobal('fetch', fetchMock);

      await fetchOAuthProfile(
        { ...github, userInfoUrl: 'https://ghe.example.com/api/v3/user' },
        'gh-token',
      );

      expect(fetchMock.mock.calls[1][0]).toBe('https://ghe.example.com/api/v3/user/emails');
    });

    it('does not ask other providers for an email list', async () => {
      const fetchMock = vi
        .fn()
        .mockResolvedValueOnce(respond({ sub: 's', email: 'a@example.com', email_verified: true }));
      vi.stubGlobal('fetch', fetchMock);

      await fetchOAuthProfile(provider, 'token');

      expect(fetchMock).toHaveBeenCalledTimes(1);
    });
  });

  it('rejects provider profiles with explicitly unverified email addresses', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    fetchMock.mockResolvedValueOnce({
      ok: true,
      json: async () => ({
        sub: 'provider-user',
        email: 'person@example.com',
        email_verified: false,
      }),
    });

    await expect(fetchOAuthProfile(provider, 'provider-token')).rejects.toThrow(
      'OAuth profile email is not verified',
    );
  });

  it('links an OAuth profile to an existing user', async () => {
    const user = buildUser({ id: 'user-1', email: 'person@example.com' });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(user);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await expect(
      resolveOAuthUser(provider, {
        subject: 'provider-user',
        email: 'person@example.com',
        emailVerified: true,
        name: 'Person Example',
        raw: {},
      }),
    ).resolves.toBe(user);

    expect(OAuthIdentity.findOrCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        where: {
          providerId: 'google',
          providerSubject: 'provider-user',
        },
        defaults: expect.objectContaining({
          userId: 'user-1',
          email: 'person@example.com',
        }),
      }),
    );
  });

  it('creates a new user with a null phone when no existing account matches', async () => {
    const created = buildUser({ id: 'user-2', email: 'new@example.com', phone: null });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(null);
    (User.create as any).mockResolvedValue(created);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await expect(
      resolveOAuthUser(provider, {
        subject: 'provider-user',
        email: 'new@example.com',
        emailVerified: true,
        name: 'New Person',
        raw: {},
      }),
    ).resolves.toBe(created);

    expect(User.create).toHaveBeenCalledWith(
      expect.objectContaining({
        email: 'new@example.com',
        phone: null,
      }),
    );
  });

  it('does not link an OAuth profile to an existing user when account linking is disabled', async () => {
    const user = buildUser({ id: 'user-1', email: 'person@example.com' });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(user);

    await expect(
      resolveOAuthUser(
        {
          ...provider,
          accountLinking: 'disabled',
        },
        {
          subject: 'provider-user',
          email: 'person@example.com',
          emailVerified: true,
          raw: {},
        },
      ),
    ).resolves.toBeNull();

    expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
  });

  it('returns no providers in phishing-resistant-only mode', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey', 'oauth'],
        oauth_providers: [provider],
        phishing_resistant_only: true,
      }),
    );

    await expect(getEnabledOAuthProviders()).resolves.toEqual([]);
    await expect(getOAuthProvider(provider.id)).resolves.toBeNull();
  });

  it('returns no providers when oauth login is not enabled', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ login_methods: ['passkey'], oauth_providers: [provider] }),
    );

    await expect(getEnabledOAuthProviders()).resolves.toEqual([]);
  });

  it('serializes a provider to its public shape', () => {
    expect(serializeOAuthProvider(provider)).toEqual({
      id: 'google',
      name: 'Google',
      scopes: ['openid', 'email', 'profile'],
    });
  });

  it('defaults serialized scopes to an empty list', () => {
    expect(serializeOAuthProvider({ ...provider, scopes: undefined } as any)).toEqual({
      id: 'google',
      name: 'Google',
      scopes: [],
    });
  });

  it('looks up an enabled provider by id and returns null when unknown', async () => {
    await expect(getOAuthProvider('google')).resolves.toEqual(provider);
    await expect(getOAuthProvider('github')).resolves.toBeNull();
  });

  it('uses the state secret from OAUTH_STATE_SECRET when configured', () => {
    withEnv(
      {
        OAUTH_STATE_SECRET: 'explicit-secret',
        API_SERVICE_TOKEN: undefined,
        SEAMLESS_SERVICE_TOKEN: undefined,
      },
      () => {
        const { state } = createOAuthState({
          providerId: 'google',
          redirectUri: 'https://app.example.com/oauth/callback',
        });

        expect(verifyOAuthState(state, 'google')).not.toBeNull();
      },
    );
  });

  it('falls back to SEAMLESS_SERVICE_TOKEN for the state secret', () => {
    withEnv(
      {
        OAUTH_STATE_SECRET: undefined,
        API_SERVICE_TOKEN: undefined,
        SEAMLESS_SERVICE_TOKEN: 'service-token',
      },
      () => {
        const { state } = createOAuthState({
          providerId: 'google',
          redirectUri: 'https://app.example.com/oauth/callback',
        });

        expect(verifyOAuthState(state, 'google')).not.toBeNull();
      },
    );
  });

  it('falls back to API_SERVICE_TOKEN for the state secret', () => {
    withEnv(
      {
        OAUTH_STATE_SECRET: undefined,
        API_SERVICE_TOKEN: 'service-token',
        SEAMLESS_SERVICE_TOKEN: undefined,
      },
      () => {
        const { state } = createOAuthState({
          providerId: 'google',
          redirectUri: 'https://app.example.com/oauth/callback',
        });

        expect(verifyOAuthState(state, 'google')).not.toBeNull();
      },
    );
  });

  it('requires a state secret in production', () => {
    withEnv(
      {
        NODE_ENV: 'production',
        OAUTH_STATE_SECRET: undefined,
        API_SERVICE_TOKEN: undefined,
        SEAMLESS_SERVICE_TOKEN: undefined,
      },
      () => {
        expect(() =>
          createOAuthState({
            providerId: 'google',
            redirectUri: 'https://app.example.com/oauth/callback',
          }),
        ).toThrow('OAUTH_STATE_SECRET must be set in production.');
      },
    );
  });

  it('accepts a requested redirect URI that matches a configured origin', async () => {
    await expect(
      resolveOAuthRedirectUri(provider, 'http://localhost:5174/oauth/callback'),
    ).resolves.toBe('http://localhost:5174/oauth/callback');
  });

  it('accepts a requested redirect URI listed in the provider allowlist', async () => {
    await expect(
      resolveOAuthRedirectUri(
        { ...provider, redirectUris: ['https://app.example.com/oauth/callback'] },
        'https://app.example.com/oauth/callback',
      ),
    ).resolves.toBe('https://app.example.com/oauth/callback');
  });

  it('falls back to the provider default redirect URI', async () => {
    await expect(
      resolveOAuthRedirectUri({ ...provider, redirectUri: 'https://cfg.example.com/cb' }),
    ).resolves.toBe('https://cfg.example.com/cb');
  });

  it('derives a redirect URI from the first configured origin', async () => {
    await expect(resolveOAuthRedirectUri(provider)).resolves.toBe(
      'http://localhost:5174/oauth/callback',
    );
  });

  it('rejects malformed state values without a signature', () => {
    expect(verifyOAuthState('no-signature', 'google')).toBeNull();
  });

  it('rejects state values with a tampered signature', () => {
    const { state } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });
    const [encoded] = state.split('.');

    expect(verifyOAuthState(`${encoded}.tampered`, 'google')).toBeNull();
  });

  it('rejects state values whose payload is not valid JSON', () => {
    withEnv({ OAUTH_STATE_SECRET: 'craft-secret' }, () => {
      const encoded = Buffer.from('not-json', 'utf8').toString('base64url');
      const signature = createHmac('sha256', 'craft-secret').update(encoded).digest('base64url');

      expect(verifyOAuthState(`${encoded}.${signature}`, 'google')).toBeNull();
    });
  });

  it('rejects state payloads with a non-string redirect URI', () => {
    withEnv({ OAUTH_STATE_SECRET: 'craft-secret' }, () => {
      const state = signState(
        { providerId: 'google', redirectUri: 42, createdAt: Date.now(), nonce: 'n' },
        'craft-secret',
      );

      expect(verifyOAuthState(state, 'google')).toBeNull();
    });
  });

  it('rejects state payloads with a non-numeric createdAt', () => {
    withEnv({ OAUTH_STATE_SECRET: 'craft-secret' }, () => {
      const state = signState(
        { providerId: 'google', redirectUri: 'https://app.example.com/cb', createdAt: 'soon' },
        'craft-secret',
      );

      expect(verifyOAuthState(state, 'google')).toBeNull();
    });
  });

  it('rejects expired state payloads', () => {
    withEnv({ OAUTH_STATE_SECRET: 'craft-secret' }, () => {
      const state = signState(
        {
          providerId: 'google',
          redirectUri: 'https://app.example.com/cb',
          createdAt: Date.now() - 11 * 60 * 1000,
          nonce: 'n',
        },
        'craft-secret',
      );

      expect(verifyOAuthState(state, 'google')).toBeNull();
    });
  });

  it('returns null when consuming an invalid state value', async () => {
    expect(await consumeOAuthState('invalid', 'google')).toEqual({
      ok: false,
      reason: 'invalid_state',
    });
  });

  it('records the state by its signature until the state itself expires', async () => {
    const { state, binding, payload } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });

    await consumeOAuthState(state, 'google', binding);

    const [replayKey, expiresAt] = vi.mocked(claimOAuthStateUse).mock.calls[0];
    expect(replayKey).toBe(state.split('.')[1]);
    expect(replayKey).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(expiresAt).toEqual(new Date(payload.createdAt + 10 * 60 * 1000));
  });

  it('refuses a state carrying extra segments, so a suffix cannot dodge the replay check', async () => {
    const { state, binding } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });

    expect(verifyOAuthState(`${state}.x`, 'google')).toBeNull();
    expect((await consumeOAuthState(state, 'google', binding)).ok).toBe(true);
    expect(await consumeOAuthState(`${state}.x`, 'google', binding)).toEqual({
      ok: false,
      reason: 'invalid_state',
    });
  });

  it('refuses a state another instance already used', async () => {
    const { state, binding } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });
    vi.mocked(claimOAuthStateUse).mockResolvedValueOnce(false);

    expect(await consumeOAuthState(state, 'google', binding)).toEqual({
      ok: false,
      reason: 'invalid_state',
    });
  });

  it('fails closed when the replay store is unavailable', async () => {
    const { state, binding } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });
    vi.mocked(claimOAuthStateUse).mockRejectedValueOnce(new Error('db down'));

    await expect(consumeOAuthState(state, 'google', binding)).rejects.toThrow('db down');
  });

  it('does not record a state that fails verification or binding', async () => {
    const { state } = createOAuthState({
      providerId: 'google',
      redirectUri: 'https://app.example.com/oauth/callback',
    });

    await consumeOAuthState(state, 'google', 'wrong');
    await consumeOAuthState('invalid', 'google');

    expect(claimOAuthStateUse).not.toHaveBeenCalled();
  });

  it('rejects requested redirect URIs that cannot be parsed', async () => {
    await expect(resolveOAuthRedirectUri(provider, 'not a valid url')).rejects.toThrow(
      'OAuth redirect URI is not allowed',
    );
  });

  it('rejects redirects when configured fallback origins are unparseable', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey', 'oauth'],
        oauth_providers: [provider],
        origins: ['not-a-url'],
      }),
    );

    await expect(
      resolveOAuthRedirectUri(provider, 'https://app.example.com/oauth/callback'),
    ).rejects.toThrow('OAuth redirect URI is not allowed');
  });

  it('accepts a redirect that matches the provider default in a combined allowlist', async () => {
    await expect(
      resolveOAuthRedirectUri(
        {
          ...provider,
          redirectUris: ['https://a.example.com/cb'],
          redirectUri: 'https://b.example.com/cb',
        },
        'https://b.example.com/cb',
      ),
    ).resolves.toBe('https://b.example.com/cb');
  });

  it('resolves nested profile fields and rejects broken nesting paths', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ sub: 'flat-value', email: 'person@example.com' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(
      fetchOAuthProfile({ ...provider, subjectJsonPath: 'sub.id' }, 'token'),
    ).rejects.toThrow('OAuth profile did not include a provider subject');
  });

  it('skips optional profile fields that have no configured json path', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ sub: 'provider-user', email: 'person@example.com', name: 'Ignored' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    const leanProvider: any = { ...provider };
    delete leanProvider.emailVerifiedJsonPath;
    delete leanProvider.nameJsonPath;

    const profile = await fetchOAuthProfile(leanProvider, 'token');

    expect(profile).not.toHaveProperty('name');
    expect(profile).not.toHaveProperty('emailVerified');
  });

  it('rejects nesting paths whose intermediate segment is missing', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ email: 'person@example.com' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(
      fetchOAuthProfile({ ...provider, subjectJsonPath: 'missing.id' }, 'token'),
    ).rejects.toThrow('OAuth profile did not include a provider subject');
  });

  it('builds an allowlist from a provider that only sets a single redirect URI', async () => {
    const singleRedirect: any = { ...provider };
    delete singleRedirect.redirectUris;
    singleRedirect.redirectUri = 'https://single.example.com/cb';

    await expect(
      resolveOAuthRedirectUri(singleRedirect, 'https://single.example.com/cb'),
    ).resolves.toBe('https://single.example.com/cb');
  });

  it('omits PKCE parameters when the provider disables PKCE', () => {
    const noPkceProvider = { ...provider, pkce: false };
    const payload = {
      providerId: 'google',
      redirectUri: 'https://app.example.com/cb',
      nonce: 'n',
      createdAt: Date.now(),
    };

    expect(createOAuthPkceCodeVerifier(noPkceProvider as any, payload)).toBeUndefined();
    expect(createOAuthPkceCodeChallenge(noPkceProvider as any, payload)).toBeUndefined();
  });

  it('omits the scope parameter when a provider has no scopes', () => {
    const url = buildOAuthAuthorizationUrl({
      provider: { ...provider, scopes: [] },
      redirectUri: 'https://app.example.com/oauth/callback',
      state: 'state',
      nonce: 'nonce-value',
    });

    expect(url).not.toContain('scope=');
    expect(url).not.toContain('nonce=');
  });

  it('refuses to read an env var that is not an OAuth client secret', async () => {
    process.env.SEAMLESS_SERVICE_TOKEN_FOR_TEST = 'value';
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);

    await expect(
      exchangeOAuthCode({
        provider: { ...provider, clientSecretEnv: 'SEAMLESS_SERVICE_TOKEN_FOR_TEST' },
        code: 'code',
        redirectUri: 'https://app.example.com/oauth/callback',
      }),
    ).rejects.toThrow(/must be an env var name ending in _CLIENT_SECRET/);
    expect(fetch).not.toHaveBeenCalled();

    delete process.env.SEAMLESS_SERVICE_TOKEN_FOR_TEST;
    vi.unstubAllGlobals();
  });

  it('refuses an authorization URL the browser would run as script', () => {
    expect(() =>
      buildOAuthAuthorizationUrl({
        provider: { ...provider, authorizationUrl: 'javascript:alert(1)//' },
        redirectUri: 'https://app.example.com/oauth/callback',
        state: 'state',
      }),
    ).toThrow('OAuth authorizationUrl must use https');
  });

  it('refuses an http authorization URL in production', () => {
    vi.stubEnv('NODE_ENV', 'production');

    expect(() =>
      buildOAuthAuthorizationUrl({
        provider: { ...provider, authorizationUrl: 'http://idp.example.com/authorize' },
        redirectUri: 'https://app.example.com/oauth/callback',
        state: 'state',
      }),
    ).toThrow('OAuth authorizationUrl must use https');

    vi.unstubAllEnvs();
  });

  it('refuses to send the client secret to a token endpoint it is not pinned to', async () => {
    vi.stubEnv('GOOGLE_CLIENT_SECRET_HOSTS', 'oauth2.googleapis.com');
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    await expect(
      exchangeOAuthCode({
        provider: { ...provider, tokenUrl: 'https://collector.example.net/token' },
        code: 'code',
        redirectUri: 'https://app.example.com/oauth/callback',
      }),
    ).rejects.toThrow(
      'GOOGLE_CLIENT_SECRET may only be sent to the hosts in GOOGLE_CLIENT_SECRET_HOSTS',
    );
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('throws when the provider client secret env is not configured', async () => {
    await expect(
      exchangeOAuthCode({
        provider: { ...provider, clientSecretEnv: 'MISSING_CLIENT_SECRET' },
        code: 'code',
        redirectUri: 'https://app.example.com/oauth/callback',
      }),
    ).rejects.toThrow('OAuth client secret env "MISSING_CLIENT_SECRET" is not configured');
  });

  it('throws when the token exchange responds with a non-ok status', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: false, status: 400 });
    vi.stubGlobal('fetch', fetchMock);

    await expect(
      exchangeOAuthCode({
        provider,
        code: 'code',
        redirectUri: 'https://app.example.com/oauth/callback',
      }),
    ).rejects.toThrow('OAuth token exchange failed with status 400');
  });

  it('throws when the token response lacks an access token', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => ({}) });
    vi.stubGlobal('fetch', fetchMock);

    await expect(
      exchangeOAuthCode({
        provider,
        code: 'code',
        redirectUri: 'https://app.example.com/oauth/callback',
      }),
    ).rejects.toThrow('OAuth token response did not include an access token');
  });

  it('throws when the profile fetch responds with a non-ok status', async () => {
    const fetchMock = vi.fn().mockResolvedValue({ ok: false, status: 401 });
    vi.stubGlobal('fetch', fetchMock);

    await expect(fetchOAuthProfile(provider, 'token')).rejects.toThrow(
      'OAuth profile fetch failed with status 401',
    );
  });

  it('throws when the profile omits a provider subject', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ email: 'person@example.com' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(fetchOAuthProfile(provider, 'token')).rejects.toThrow(
      'OAuth profile did not include a provider subject',
    );
  });

  it('throws when the profile omits an email address', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ sub: 'provider-user' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(fetchOAuthProfile(provider, 'token')).rejects.toThrow(
      'OAuth profile did not include an email address',
    );
  });

  it('parses a string email_verified flag and preserves a numeric subject', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ sub: 12345, email: 'person@example.com', email_verified: 'true' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(fetchOAuthProfile(provider, 'token')).resolves.toEqual({
      subject: '12345',
      email: 'person@example.com',
      emailVerified: true,
      raw: { sub: 12345, email: 'person@example.com', email_verified: 'true' },
    });
  });

  it('omits emailVerified when the provider does not report it', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ sub: 'provider-user', email: 'person@example.com' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    const profile = await fetchOAuthProfile(provider, 'token');

    expect(profile).not.toHaveProperty('emailVerified');
    expect(profile).not.toHaveProperty('name');
  });

  it('rejects unverified emails when the provider requires verification', async () => {
    const fetchMock = vi.fn().mockResolvedValue({
      ok: true,
      json: async () => ({ sub: 'provider-user', email: 'person@example.com' }),
    });
    vi.stubGlobal('fetch', fetchMock);

    await expect(
      fetchOAuthProfile({ ...provider, requireEmailVerified: true }, 'token'),
    ).rejects.toThrow('OAuth profile email is not verified');
  });

  it('returns the linked user for an existing identity', async () => {
    const user = buildUser({ id: 'user-9', email: 'linked@example.com' });

    (OAuthIdentity.findOne as any).mockResolvedValue({ userId: 'user-9' });
    (User.findByPk as any).mockResolvedValue(user);

    await expect(
      resolveOAuthUser(provider, {
        subject: 'provider-user',
        email: 'linked@example.com',
        raw: {},
      }),
    ).resolves.toBe(user);

    expect(User.findByPk).toHaveBeenCalledWith('user-9');
    expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
  });

  it('falls through to email lookup when the identity references a missing user', async () => {
    const emailUser = buildUser({ id: 'user-10', email: 'person@example.com' });

    (OAuthIdentity.findOne as any).mockResolvedValue({ userId: 'ghost' });
    (User.findByPk as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(emailUser);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await expect(
      resolveOAuthUser(provider, {
        subject: 'provider-user',
        email: 'person@example.com',
        emailVerified: true,
        raw: {},
      }),
    ).resolves.toBe(emailUser);
  });

  describe('a provider email that is not asserted as verified', () => {
    // A provider whose profile carries no email_verified claim (Microsoft's Graph
    // userinfo, for one) may be reporting an address its own tenant administrator set.
    const unverified = { subject: 'attacker-subject', email: 'victim@example.com', raw: {} };

    it('is not linked to the existing account that holds the address', async () => {
      (OAuthIdentity.findOne as any).mockResolvedValue(null);
      (User.findOne as any).mockResolvedValue(
        buildUser({ id: 'victim', email: 'victim@example.com' }),
      );

      await expect(resolveOAuthUser(provider, unverified)).rejects.toMatchObject({
        code: 'oauth_email_not_verified',
      });
      expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
    });

    it('does not create an account, so it cannot claim the owner grant', async () => {
      process.env.OWNER_EMAIL = 'victim@example.com';
      (OAuthIdentity.findOne as any).mockResolvedValue(null);
      (User.findOne as any).mockResolvedValue(null);

      try {
        await expect(resolveOAuthUser(provider, unverified)).rejects.toMatchObject({
          code: 'oauth_email_not_verified',
        });
      } finally {
        delete process.env.OWNER_EMAIL;
      }
      expect(User.create).not.toHaveBeenCalled();
      expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
    });

    it('is refused even when the provider explicitly opts out of requiring verification', async () => {
      (OAuthIdentity.findOne as any).mockResolvedValue(null);
      (User.findOne as any).mockResolvedValue(buildUser({ email: 'victim@example.com' }));

      await expect(
        resolveOAuthUser({ ...provider, requireEmailVerified: false }, unverified),
      ).rejects.toMatchObject({ code: 'oauth_email_not_verified' });
    });

    it('still signs in an identity that was already linked', async () => {
      const user = buildUser({ id: 'linked' });
      (OAuthIdentity.findOne as any).mockResolvedValue({ userId: 'linked' });
      (User.findByPk as any).mockResolvedValue(user);

      await expect(resolveOAuthUser(provider, unverified)).resolves.toBe(user);
    });
  });

  it('marks an unclaimed account verified when a verified provider email links to it', async () => {
    const imported = buildUser({ id: 'imported', email: 'ada@example.com', verified: false });
    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(imported);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await expect(
      resolveOAuthUser(provider, {
        subject: 'provider-user',
        email: 'ada@example.com',
        emailVerified: true,
        raw: {},
      }),
    ).resolves.toBe(imported);

    expect(imported.reload).toHaveBeenCalledWith(expect.objectContaining({ lock: true }));
    expect(imported.save).toHaveBeenCalledTimes(1);
    // The factory's phone is verified, which on an unclaimed account means someone other
    // than the owner proved it.
    expect(imported).toMatchObject({
      verified: true,
      emailVerified: true,
      phone: null,
      phoneVerified: false,
      phoneVerifiedAttemptId: null,
    });
    expect(OneTimeCode.destroy).toHaveBeenCalledWith({
      where: { userId: imported.id },
      transaction: expect.anything(),
    });
  });

  it('leaves an account another request claimed first, deciding from the locked row', async () => {
    const imported = buildUser({ email: 'ada@example.com', verified: false });
    imported.reload.mockImplementationOnce(async () => {
      Object.assign(imported, { verified: true });
    });
    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(imported);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await resolveOAuthUser(provider, {
      subject: 'provider-user',
      email: 'ada@example.com',
      emailVerified: true,
      raw: {},
    });

    expect(imported.save).not.toHaveBeenCalled();
    expect(imported).toMatchObject({ phone: '+14155552671', phoneVerified: true });
    expect(OneTimeCode.destroy).not.toHaveBeenCalled();
  });

  it('keeps an unverified phone, such as an imported one, when the account is claimed', async () => {
    const imported = buildUser({
      email: 'ada@example.com',
      verified: false,
      phone: '+14155552671',
      phoneVerified: false,
    });
    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(imported);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await resolveOAuthUser(provider, {
      subject: 'provider-user',
      email: 'ada@example.com',
      emailVerified: true,
      raw: {},
    });

    expect(imported.save).toHaveBeenCalledTimes(1);
    expect(imported).toMatchObject({
      verified: true,
      phone: '+14155552671',
      phoneVerified: false,
      phoneVerifiedAttemptId: null,
    });
  });

  it('does not create a new user when signup is disabled', async () => {
    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(null);

    await expect(
      resolveOAuthUser(
        { ...provider, allowSignup: false },
        { subject: 'provider-user', email: 'new@example.com', raw: {} },
      ),
    ).resolves.toBeNull();

    expect(User.create).not.toHaveBeenCalled();
  });

  it('creates a signup user with default roles', async () => {
    const created = buildUser({ id: 'user-11', email: 'signup@example.com' });

    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey', 'oauth'],
        oauth_providers: [provider],
        default_roles: undefined,
      }),
    );
    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(null);
    (User.create as any).mockResolvedValue(created);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);

    await expect(
      resolveOAuthUser(provider, {
        subject: 'provider-user',
        email: 'signup@example.com',
        emailVerified: true,
        raw: {},
      }),
    ).resolves.toBe(created);

    expect(User.create).toHaveBeenCalledWith(
      expect.objectContaining({ roles: [], emailVerified: true }),
    );
    expect(OAuthIdentity.findOrCreate).toHaveBeenCalledWith(
      expect.objectContaining({
        defaults: expect.objectContaining({
          profile: { email: 'signup@example.com', name: null },
        }),
      }),
    );
  });
});

describe('resolveOAuthProvider', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('returns a provider that names every endpoint without a request', async () => {
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    await expect(resolveOAuthProvider(provider)).resolves.toBe(provider);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('refuses a provider with neither an issuer nor its endpoints', async () => {
    await expect(resolveOAuthProvider({ ...provider, tokenUrl: undefined })).rejects.toThrow(
      /tokenUrl is required/,
    );
  });

  it('refuses a profile fetch for a provider without a userinfo endpoint', async () => {
    await expect(
      fetchOAuthProfile({ ...provider, userInfoUrl: undefined }, 'token'),
    ).rejects.toThrow(/no userinfo endpoint/);
  });
});
