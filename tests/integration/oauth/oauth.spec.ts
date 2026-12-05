import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Application } from 'express';

import { createApp } from '../../../src/app.js';
import { getSystemConfig } from '../../../src/config/getSystemConfig.js';
import {
  createRefreshTokenLookup,
  generateRefreshToken,
  signAccessToken,
} from '../../../src/lib/token.js';
import { exportJWK, generateKeyPair, SignJWT } from 'jose';

import { Credential } from '../../../src/models/credentials.js';
import { OAuthIdentity } from '../../../src/models/oauthIdentities.js';
import { OrganizationMembership } from '../../../src/models/organizationMemberships.js';
import { Organization } from '../../../src/models/organizations.js';
import { UserExternalId } from '../../../src/models/userExternalIds.js';
import { Session } from '../../../src/models/sessions.js';
import { User } from '../../../src/models/users.js';
import { AuthEventService } from '../../../src/services/authEventService.js';
import { clearOAuthDiscoveryCache } from '../../../src/services/oauthDiscovery.js';
import { buildSystemConfig } from '../../factories/systemConfigFactory.js';
import {
  buildOrganization,
  buildOrganizationMembership,
} from '../../factories/organizationFactory.js';
import { buildUser } from '../../factories/userFactory.js';

const claimedStates = new Set<string>();

vi.mock('../../../src/services/oidcPayloadStore.js', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../src/services/oidcPayloadStore.js')>()),
  claimOAuthStateUse: vi.fn(async (stateHash: string) => {
    if (claimedStates.has(stateHash)) return false;
    claimedStates.add(stateHash);
    return true;
  }),
}));

let app: Application;

const provider = {
  id: 'google',
  name: 'Google',
  enabled: true,
  clientId: 'client-id',
  clientSecretEnv: 'GOOGLE_CLIENT_SECRET',
  authorizationUrl: 'https://accounts.google.com/o/oauth2/v2/auth',
  tokenUrl: 'https://oauth2.googleapis.com/token',
  userInfoUrl: 'https://openidconnect.googleapis.com/v1/userinfo',
  scopes: ['openid', 'email'],
  redirectUri: 'http://localhost:5174/oauth/callback',
  redirectUris: ['http://localhost:5174/oauth/callback'],
  subjectJsonPath: 'sub',
  emailJsonPath: 'email',
  emailVerifiedJsonPath: 'email_verified',
  nameJsonPath: 'name',
  allowSignup: true,
  accountLinking: 'email' as const,
  requireEmailVerified: false,
};

beforeAll(async () => {
  app = await createApp();
});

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

describe('OAuth routes', () => {
  it('lists enabled OAuth providers without secrets', async () => {
    const res = await request(app).get('/oauth/providers');

    expect(res.status).toBe(200);
    expect(res.body.providers).toEqual([
      {
        id: 'google',
        name: 'Google',
        scopes: ['openid', 'email'],
      },
    ]);
    expect(JSON.stringify(res.body)).not.toContain('GOOGLE_CLIENT_SECRET');
  });

  it('hides OAuth providers when OAuth login is disabled', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey'],
        oauth_providers: [provider],
      }),
    );

    const providersRes = await request(app).get('/oauth/providers');
    const startRes = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

    expect(providersRes.status).toBe(200);
    expect(providersRes.body.providers).toEqual([]);
    expect(startRes.status).toBe(404);
  });

  it('starts OAuth login with a signed state and authorization URL', async () => {
    const res = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
      returnTo: 'http://localhost:5174/dashboard',
    });

    expect(res.status).toBe(200);
    expect(res.body.provider.id).toBe('google');
    expect(res.body.state).toMatch(/\./);
    expect(res.body.authorizationUrl).toContain('client_id=client-id');
    expect(res.body.authorizationUrl).toContain('state=');
    expect(res.body.authorizationUrl).toContain('nonce=');
    expect(res.body.authorizationUrl).toContain('code_challenge=');
    expect(res.body.authorizationUrl).toContain('code_challenge_method=S256');
  });

  it('returns a binding for the client that started the sign-in, never to the provider', async () => {
    const res = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

    expect(res.status).toBe(200);
    expect(res.body.binding).toEqual(expect.any(String));
    expect(res.body.authorizationUrl).not.toContain(res.body.binding);
    expect(res.body.state).not.toContain(res.body.binding);
  });

  it.each([
    ['without the binding', undefined, 'state_binding_missing'],
    ['with another binding', 'A'.repeat(43), 'state_binding_mismatch'],
  ])('refuses a callback %s before contacting the provider', async (_label, binding, reason) => {
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    const res = await request(app)
      .post('/oauth/google/callback')
      .send({ code: 'attacker-code', state: start.body.state, binding });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Invalid OAuth state');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason },
      }),
    );
  });

  it('ignores a returnTo that does not match an allowed origin', async () => {
    const res = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
      returnTo: 'https://unrelated.example.com/landing',
    });

    expect(res.status).toBe(200);
    expect(res.body.state).toMatch(/\./);
    expect(res.body.authorizationUrl).not.toContain('unrelated.example.com');
  });

  it('rejects redirect URI prefix lookalikes', async () => {
    const res = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174.evil.test/oauth/callback',
    });

    expect(res.status).toBe(400);
  });

  // z.url() accepted these, so the guard lives in RedirectTargetSchema now. The value
  // is navigated to by the client, which makes it the same sink a magic link is.
  it.each(['javascript:alert(1)', 'data:text/html,<script>alert(1)</script>'])(
    'refuses a %s returnTo at the start of the flow',
    async (returnTo) => {
      const res = await request(app).post('/oauth/google/start').send({
        redirectUri: 'http://localhost:5174/oauth/callback',
        returnTo,
      });

      expect(res.status).toBe(400);
    },
  );

  // returnTo is carried in the signed state, so the value that comes back is the one
  // validated against the configured origins at /start, not one the callback supplied.
  it('returns the requested returnTo from the signed state', async () => {
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
      returnTo: 'http://localhost:5174/dashboard',
    });

    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => ({ access_token: 'provider-token' }) })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          sub: 'provider-user',
          email: 'person@example.com',
          email_verified: true,
        }),
      });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);
    (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (signAccessToken as any).mockResolvedValue('access-token');
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');

    const res = await request(app)
      .post('/oauth/google/callback')
      .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });

    expect(res.status).toBe(200);
    expect(res.body.returnTo).toBe('http://localhost:5174/dashboard');
  });

  // A provider account proves an outside identity, which is what someone taking over a
  // break-glass account would have, so it never signs one in.
  it('refuses to sign in a break-glass admin with OAuth', async () => {
    vi.stubEnv('BREAK_GLASS_EMAILS', 'person@example.com');
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => ({ access_token: 'provider-token' }) })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          sub: 'provider-user',
          email: 'person@example.com',
          email_verified: true,
        }),
      });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);
    (User.findOne as any).mockResolvedValue(
      buildUser({ id: 'user-1', email: 'person@example.com', phone: null, roles: ['admin'] }),
    );

    const res = await request(app)
      .post('/oauth/google/callback')
      .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });

    vi.unstubAllEnvs();
    expect(res.status).toBe(403);
    expect(res.body).toEqual({ error: 'login_method_disabled' });
    expect(Session.create).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: expect.objectContaining({ reason: 'break_glass_strong_factor_required' }),
      }),
    );
  });

  it('omits returnTo when the caller asked for none', async () => {
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);

    fetchMock
      .mockResolvedValueOnce({ ok: true, json: async () => ({ access_token: 'provider-token' }) })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({
          sub: 'provider-user',
          email: 'person@example.com',
          email_verified: true,
        }),
      });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);
    (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (signAccessToken as any).mockResolvedValue('access-token');
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');

    const res = await request(app)
      .post('/oauth/google/callback')
      .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });

    expect(res.status).toBe(200);
    expect(res.body).not.toHaveProperty('returnTo');
  });

  it('finishes OAuth login and issues a SeamlessAuth session', async () => {
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

    const user = buildUser({
      id: 'user-1',
      email: 'person@example.com',
      phone: null,
      roles: ['user'],
    });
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
          email: 'person@example.com',
          email_verified: true,
          name: 'Person Example',
        }),
      });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);
    (User.findOne as any).mockResolvedValue(user);
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (signAccessToken as any).mockResolvedValue('access-token');
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');

    const res = await request(app).post('/oauth/google/callback').send({
      code: 'oauth-code',
      state: start.body.state,
      binding: start.body.binding,
    });

    expect(res.status).toBe(200);
    expect(fetchMock).toHaveBeenNthCalledWith(
      1,
      'https://oauth2.googleapis.com/token',
      expect.objectContaining({
        method: 'POST',
      }),
    );
    expect((fetchMock.mock.calls[0][1]?.body as URLSearchParams).get('code_verifier')).toEqual(
      expect.any(String),
    );
    expect(fetchMock).toHaveBeenNthCalledWith(
      2,
      'https://openidconnect.googleapis.com/v1/userinfo',
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: 'Bearer provider-token',
        }),
      }),
    );
    expect(res.body).toEqual(
      expect.objectContaining({
        message: 'Success',
        token: 'access-token',
        sub: 'user-1',
      }),
    );

    const replay = await request(app).post('/oauth/google/callback').send({
      code: 'oauth-code-replay',
      state: start.body.state,
      binding: start.body.binding,
    });

    expect(replay.status).toBe(400);
    expect(replay.body.error).toBe('Invalid OAuth state');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('signs in through a verified ID token and links the imported user it names', async () => {
    const tenant = '2c0d53c2-a541-452b-b71b-54c7f15e5877';
    const issuer = `https://login.microsoftonline.com/${tenant}/v2.0`;
    const jwksUri = `https://login.microsoftonline.com/${tenant}/discovery/v2.0/keys`;
    const entra = {
      ...provider,
      id: 'microsoft',
      clientSecretEnv: 'MICROSOFT_CLIENT_SECRET',
      authorizationUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/authorize`,
      tokenUrl: `https://login.microsoftonline.com/${tenant}/oauth2/v2.0/token`,
      userInfoUrl: 'https://graph.microsoft.com/oidc/userinfo',
      emailVerifiedJsonPath: 'xms_edov',
      issuer,
      jwksUri,
      externalIdSource: 'entra-id',
      externalIdJsonPath: 'oid',
    };
    vi.stubEnv('MICROSOFT_CLIENT_SECRET', 'secret');
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ login_methods: ['passkey', 'oauth'], oauth_providers: [entra] }),
    );

    const start = await request(app).post('/oauth/microsoft/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });
    expect(new URL(start.body.authorizationUrl).searchParams.get('nonce')).toBeTruthy();
    const { nonce } = JSON.parse(
      Buffer.from(start.body.state.split('.')[0], 'base64url').toString('utf8'),
    );

    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256', use: 'sig' };
    const idToken = await new SignJWT({ nonce, oid: 'oid-ada', email: 'ada@town.example' })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(issuer)
      .setAudience('client-id')
      .setSubject('pairwise-sub')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey);

    const fetchMock = vi.fn(async (url: unknown) => {
      const target = String(url);
      if (target === entra.tokenUrl) {
        return { ok: true, json: async () => ({ access_token: 'at', id_token: idToken }) };
      }
      if (target === jwksUri) {
        return new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
      }
      throw new Error(`unexpected fetch ${target}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    const imported = buildUser({ id: 'imported-ada', email: 'ada@town.example', verified: false });
    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);
    (UserExternalId.findOne as any).mockResolvedValue({ userId: 'imported-ada' });
    (User.findByPk as any).mockResolvedValue(imported);
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (signAccessToken as any).mockResolvedValue('access-token');
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');

    const res = await request(app)
      .post('/oauth/microsoft/callback')
      .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });

    expect(res.status).toBe(200);
    expect(res.body.sub).toBe('imported-ada');
    expect(fetchMock.mock.calls.map(([url]) => String(url))).not.toContain(entra.userInfoUrl);
    expect(UserExternalId.findOne).toHaveBeenCalledWith({
      where: { source: 'entra-id', externalId: 'oid-ada' },
    });
  });

  it('signs in through a provider configured from its issuer alone', async () => {
    clearOAuthDiscoveryCache();
    const issuer = 'https://idp.example.com';
    const discovered = {
      issuer,
      authorization_endpoint: 'https://idp.example.com/authorize',
      token_endpoint: 'https://idp.example.com/token',
      jwks_uri: 'https://idp.example.com/keys',
    };
    const {
      authorizationUrl: _authorizationUrl,
      tokenUrl: _tokenUrl,
      userInfoUrl: _userInfoUrl,
      ...rest
    } = provider;
    const issuerOnly = { ...rest, id: 'idp', issuer };
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ login_methods: ['passkey', 'oauth'], oauth_providers: [issuerOnly] }),
    );

    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256' };
    let idToken = '';
    const fetchMock = vi.fn(async (url: unknown) => {
      const target = String(url);
      if (target === `${issuer}/.well-known/openid-configuration`) {
        return new Response(JSON.stringify(discovered), { status: 200 });
      }
      if (target === discovered.jwks_uri) {
        return new Response(JSON.stringify({ keys: [jwk] }), { status: 200 });
      }
      if (target === discovered.token_endpoint) {
        return new Response(JSON.stringify({ access_token: 'at', id_token: idToken }));
      }
      throw new Error(`unexpected fetch ${target}`);
    });
    vi.stubGlobal('fetch', fetchMock);

    const start = await request(app)
      .post('/oauth/idp/start')
      .send({ redirectUri: 'http://localhost:5174/oauth/callback' });

    expect(start.status).toBe(200);
    expect(start.body.authorizationUrl).toMatch(/^https:\/\/idp\.example\.com\/authorize\?/);

    const { nonce } = JSON.parse(
      Buffer.from(start.body.state.split('.')[0], 'base64url').toString('utf8'),
    );
    idToken = await new SignJWT({ nonce, email: 'ada@example.com', email_verified: true })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(issuer)
      .setAudience('client-id')
      .setSubject('ada')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey);

    (OAuthIdentity.findOne as any).mockResolvedValue({ userId: 'user-ada' });
    (User.findByPk as any).mockResolvedValue(buildUser({ id: 'user-ada' }));
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (signAccessToken as any).mockResolvedValue('access-token');
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');

    const res = await request(app)
      .post('/oauth/idp/callback')
      .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });

    expect(res.status).toBe(200);
    expect(
      fetchMock.mock.calls.filter(([url]) => String(url).endsWith('openid-configuration')),
    ).toHaveLength(1);
    vi.unstubAllGlobals();
  });

  it('fails the start of a sign-in whose issuer cannot be discovered', async () => {
    clearOAuthDiscoveryCache();
    const {
      authorizationUrl: _authorizationUrl,
      tokenUrl: _tokenUrl,
      userInfoUrl: _userInfoUrl,
      ...rest
    } = provider;
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey', 'oauth'],
        oauth_providers: [{ ...rest, id: 'idp', issuer: 'https://down.example.com' }],
      }),
    );
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => new Response('down', { status: 503 })),
    );

    const res = await request(app)
      .post('/oauth/idp/start')
      .send({ redirectUri: 'http://localhost:5174/oauth/callback' });

    vi.unstubAllGlobals();
    expect(res.status).toBe(400);
    expect(res.body.error).toBe('OAuth start failed');
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'idp', reason: 'start_failed', detail: 'provider_unusable' },
      }),
    );
  });

  it('refuses an ID token minted for a different sign-in', async () => {
    const issuer = 'https://idp.example.com';
    const jwksUri = 'https://idp.example.com/keys';
    const oidc = { ...provider, id: 'idp', issuer, jwksUri };
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({ login_methods: ['passkey', 'oauth'], oauth_providers: [oidc] }),
    );
    const start = await request(app)
      .post('/oauth/idp/start')
      .send({ redirectUri: 'http://localhost:5174/oauth/callback' });

    const { privateKey, publicKey } = await generateKeyPair('RS256');
    const jwk = { ...(await exportJWK(publicKey)), kid: 'k1', alg: 'RS256' };
    const idToken = await new SignJWT({ nonce: 'someone-elses-nonce', email: 'a@example.com' })
      .setProtectedHeader({ alg: 'RS256', kid: 'k1' })
      .setIssuer(issuer)
      .setAudience('client-id')
      .setSubject('s')
      .setIssuedAt()
      .setExpirationTime('5m')
      .sign(privateKey);
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: unknown) =>
        String(url) === jwksUri
          ? new Response(JSON.stringify({ keys: [jwk] }), { status: 200 })
          : { ok: true, json: async () => ({ access_token: 'at', id_token: idToken }) },
      ),
    );

    const res = await request(app)
      .post('/oauth/idp/callback')
      .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });

    expect(res.status).toBe(400);
    expect(res.body.code).toBe('oauth_invalid_id_token');
    expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
  });

  it('logs and returns 400 when the login start fails', async () => {
    const res = await request(app).post('/oauth/google/start').send({
      redirectUri: 'https://evil.example.com/oauth/callback',
    });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('OAuth start failed');
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'start_failed', detail: 'redirect_not_allowed' },
      }),
    );
  });

  it('refuses an app scheme the provider does not allow, and says that is why', async () => {
    const res = await request(app).post('/oauth/google/start').send({
      redirectUri: 'myapp://oauth/callback?code=secret',
    });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('OAuth start failed');
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'start_failed', detail: 'redirect_not_allowed' },
      }),
    );
  });

  it('returns 404 when the callback provider is unknown', async () => {
    const res = await request(app).post('/oauth/unknown/callback').send({
      code: 'oauth-code',
      state: 'some-state',
    });

    expect(res.status).toBe(404);
    expect(res.body.error).toBe('OAuth provider not found');
  });

  it('returns 403 when signup is disabled and no user matches', async () => {
    (getSystemConfig as any).mockResolvedValue(
      buildSystemConfig({
        login_methods: ['passkey', 'oauth'],
        oauth_providers: [{ ...provider, allowSignup: false }],
      }),
    );

    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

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
          email: 'nouser@example.com',
          email_verified: true,
        }),
      });

    (OAuthIdentity.findOne as any).mockResolvedValue(null);
    (User.findOne as any).mockResolvedValue(null);

    const res = await request(app).post('/oauth/google/callback').send({
      code: 'oauth-code',
      state: start.body.state,
      binding: start.body.binding,
    });

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('OAuth signup is disabled');
    expect(Session.create).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'signup_disabled' },
      }),
    );
  });

  it('fails closed when OAuth callback secrets are missing', async () => {
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });
    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    vi.stubEnv('GOOGLE_CLIENT_SECRET', '');

    const res = await request(app).post('/oauth/google/callback').send({
      code: 'oauth-code',
      state: start.body.state,
      binding: start.body.binding,
    });

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('OAuth login failed');
    expect(fetchMock).not.toHaveBeenCalled();
    expect(Session.create).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'callback_failed' },
      }),
    );
  });

  const callbackWithProfile = async (profile: Record<string, unknown>) => {
    const start = await request(app).post('/oauth/google/start').send({
      redirectUri: 'http://localhost:5174/oauth/callback',
    });

    const fetchMock = vi.fn();
    vi.stubGlobal('fetch', fetchMock);
    fetchMock
      .mockResolvedValueOnce({
        ok: true,
        json: async () => ({ access_token: 'provider-token' }),
      })
      .mockResolvedValueOnce({
        ok: true,
        json: async () => profile,
      });

    return request(app).post('/oauth/google/callback').send({
      code: 'oauth-code',
      state: start.body.state,
      binding: start.body.binding,
    });
  };

  it('surfaces oauth_missing_email when the profile has no email', async () => {
    const res = await callbackWithProfile({ sub: 'provider-user', email_verified: true });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({
      error: 'OAuth profile did not include an email address',
      code: 'oauth_missing_email',
    });
    expect(Session.create).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'oauth_missing_email' },
      }),
    );
  });

  it('surfaces oauth_email_not_verified when the provider reports an unverified email', async () => {
    const res = await callbackWithProfile({
      sub: 'provider-user',
      email: 'person@example.com',
      email_verified: false,
    });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({
      error: 'OAuth profile email is not verified',
      code: 'oauth_email_not_verified',
    });
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'oauth_email_not_verified' },
      }),
    );
  });

  it('surfaces oauth_missing_subject when the profile has no provider subject', async () => {
    const res = await callbackWithProfile({ email: 'person@example.com', email_verified: true });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({
      error: 'OAuth profile did not include a provider subject',
      code: 'oauth_missing_subject',
    });
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'oauth_login_failed',
        metadata: { providerId: 'google', reason: 'oauth_missing_subject' },
      }),
    );
  });

  describe('migration cutover', () => {
    async function finishGoogleSignIn() {
      const start = await request(app).post('/oauth/google/start').send({
        redirectUri: 'http://localhost:5174/oauth/callback',
      });
      const fetchMock = vi.fn();
      vi.stubGlobal('fetch', fetchMock);
      fetchMock
        .mockResolvedValueOnce({ ok: true, json: async () => ({ access_token: 'provider-token' }) })
        .mockResolvedValueOnce({
          ok: true,
          json: async () => ({
            sub: 'provider-user',
            email: 'person@example.com',
            email_verified: true,
          }),
        });

      return request(app)
        .post('/oauth/google/callback')
        .send({ code: 'oauth-code', state: start.body.state, binding: start.body.binding });
    }

    beforeEach(() => {
      (OAuthIdentity.findOne as any).mockResolvedValue(null);
      (OAuthIdentity.findOrCreate as any).mockResolvedValue([]);
      (Session.create as any).mockResolvedValue({ id: 'session-1' });
      (signAccessToken as any).mockResolvedValue('access-token');
      (generateRefreshToken as any).mockReturnValue('refresh-token');
      (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    });

    function promptEnrollmentFor(promptPasskeyEnrollment: boolean) {
      (getSystemConfig as any).mockResolvedValue(
        buildSystemConfig({
          login_methods: ['passkey', 'oauth'],
          oauth_providers: [{ ...provider, promptPasskeyEnrollment }],
        }),
      );
    }

    it('sends a user without a passkey into passkey enrollment', async () => {
      promptEnrollmentFor(true);
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (Credential.count as any).mockResolvedValue(0);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(200);
      expect(res.body.nextStep).toBe('enroll_passkey');
      expect(res.body.token).toBe('access-token');
      expect(Credential.count).toHaveBeenCalledWith({ where: { userId: 'user-1' } });
    });

    it('omits nextStep for a user who already has a passkey', async () => {
      promptEnrollmentFor(true);
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (Credential.count as any).mockResolvedValue(1);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(200);
      expect(res.body).not.toHaveProperty('nextStep');
    });

    // Only a provider being migrated off asks for it; a primary sign-in method does not.
    it('omits nextStep when the provider does not prompt for enrollment', async () => {
      promptEnrollmentFor(false);
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (Credential.count as any).mockResolvedValue(0);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(200);
      expect(res.body).not.toHaveProperty('nextStep');
      expect(Credential.count).not.toHaveBeenCalled();
    });

    it('refuses an account that holds a passkey when passkey fallback is off', async () => {
      (getSystemConfig as any).mockResolvedValue(
        buildSystemConfig({
          login_methods: ['passkey', 'oauth'],
          passkey_login_fallback_enabled: false,
          oauth_providers: [provider],
        }),
      );
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (Credential.count as any).mockResolvedValue(1);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(403);
      expect(res.body).toEqual({ error: 'login_method_disabled' });
      expect(Session.create).not.toHaveBeenCalled();
      expect(AuthEventService.log).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'oauth_login_failed',
          userId: 'user-1',
          metadata: expect.objectContaining({ reason: 'passkey_required' }),
        }),
      );
      expect(AuthEventService.log).not.toHaveBeenCalledWith(
        expect.objectContaining({ type: 'oauth_login_success' }),
      );
    });

    it('signs in an account with no passkey when passkey fallback is off', async () => {
      (getSystemConfig as any).mockResolvedValue(
        buildSystemConfig({
          login_methods: ['passkey', 'oauth'],
          passkey_login_fallback_enabled: false,
          oauth_providers: [provider],
        }),
      );
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (Credential.count as any).mockResolvedValue(0);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(200);
      expect(res.body.token).toBe('access-token');
    });

    it('refuses a member of an organization that retired the provider, before linking', async () => {
      const user = buildUser({ id: 'user-1', phone: null, verified: false });
      (User.findOne as any).mockResolvedValue(user);
      (OrganizationMembership.findAll as any).mockResolvedValue([buildOrganizationMembership()]);
      (Organization.findAll as any).mockResolvedValue([
        buildOrganization({ retiredOAuthProviders: ['google'] }),
      ]);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(403);
      expect(res.body.code).toBe('oauth_provider_retired');
      expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
      expect(user.update).not.toHaveBeenCalled();
      expect(Session.create).not.toHaveBeenCalled();
      expect(AuthEventService.log).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'oauth_login_failed',
          userId: 'user-1',
          metadata: expect.objectContaining({ reason: 'provider_retired' }),
        }),
      );
    });

    it('refuses a revoked account that matches by email, before claiming or linking', async () => {
      const user = buildUser({ id: 'user-1', phone: null, verified: false, revoked: true });
      (User.findOne as any).mockResolvedValue(user);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(403);
      expect(res.body).toEqual({ error: 'login_method_disabled' });
      expect(OAuthIdentity.findOrCreate).not.toHaveBeenCalled();
      expect(user.update).not.toHaveBeenCalled();
      expect(Session.create).not.toHaveBeenCalled();
      expect(AuthEventService.log).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'oauth_login_failed',
          userId: 'user-1',
          metadata: expect.objectContaining({ reason: 'account_revoked' }),
        }),
      );
    });

    it('refuses a revoked account whose identity is already linked', async () => {
      (OAuthIdentity.findOne as any).mockResolvedValue({ userId: 'user-1' });
      (User.findByPk as any).mockResolvedValue(
        buildUser({ id: 'user-1', phone: null, revoked: true }),
      );

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(403);
      expect(res.body).toEqual({ error: 'login_method_disabled' });
      expect(Session.create).not.toHaveBeenCalled();
    });

    it('refuses a returning user whose identity is already linked', async () => {
      (OAuthIdentity.findOne as any).mockResolvedValue({ userId: 'user-1' });
      (User.findByPk as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (OrganizationMembership.findAll as any).mockResolvedValue([buildOrganizationMembership()]);
      (Organization.findAll as any).mockResolvedValue([
        buildOrganization({ retiredOAuthProviders: ['google'] }),
      ]);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(403);
      expect(Session.create).not.toHaveBeenCalled();
    });

    it('signs in a member of an organization that retired a different provider', async () => {
      (User.findOne as any).mockResolvedValue(buildUser({ id: 'user-1', phone: null }));
      (OrganizationMembership.findAll as any).mockResolvedValue([buildOrganizationMembership()]);
      (Organization.findAll as any).mockResolvedValue([
        buildOrganization({ retiredOAuthProviders: ['legacy-idp'] }),
      ]);

      const res = await finishGoogleSignIn();

      expect(res.status).toBe(200);
    });
  });
});
