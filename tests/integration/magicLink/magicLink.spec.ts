import { mintInternalServiceToken } from '../../factories/serviceTokenFactory.js';
import { Op } from 'sequelize';
import request from 'supertest';
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { Application } from 'express';

import { OneTimeCode } from '../../../src/models/oneTimeCodes.js';
import { User } from '../../../src/models/users.js';
import { Credential } from '../../../src/models/credentials.js';
import { MagicLinkToken } from '../../../src/models/magicLinks.js';
import { Session } from '../../../src/models/sessions.js';

import { createApp } from '../../../src/app.js';
import { getSystemConfig } from '../../../src/config/getSystemConfig.js';
import {
  pollMagicLinkConfirmation,
  requestMagicLink,
  confirmMagicLink,
  verifyMagicLink,
} from '../../../src/controllers/magicLinks.js';
import {
  createRefreshTokenLookup,
  generateRefreshToken,
  signAccessToken,
} from '../../../src/lib/token.js';
import { AuthEventService } from '../../../src/services/authEventService.js';
import { verifyJwtWithKid } from '../../../src/services/sessionService.js';
import { sendMagicLinkEmail } from '../../../src/services/messagingService.js';
import { hashDeviceFingerprint, hashSha256 } from '../../../src/utils/utils.js';
import { LoginHook } from '../../../src/models/loginHooks.js';
import { buildLoginHook, startHookServer } from '../../factories/loginHookFactory.js';

let app: Application;

const CODE = 'fragment-code';

function buildMagicLink(overrides: any = {}) {
  return {
    id: 'link-1',
    user_id: 'user-1',
    token_hash: 'hash',
    code_hash: hashSha256(CODE),
    used_at: null,
    expires_at: new Date(Date.now() + 100000),
    ip_hash: 'ip',
    user_agent_hash: 'ua',
    attempt_id: 'attempt-1',
    requested_device_class: 'macos',
    created_at: new Date('2026-10-16T12:00:00.000Z'),
    ...overrides,
  };
}

function directRes() {
  const res: any = {};
  res.status = vi.fn().mockReturnValue(res);
  res.json = vi.fn().mockReturnValue(res);
  res.end = vi.fn().mockReturnValue(res);
  return res;
}

function directVerifyReq(opts: {
  ip: string;
  userAgent: string;
  bearer?: string;
  trusted?: boolean;
}) {
  return {
    params: { token: 'token' },
    ip: opts.ip,
    ...(opts.trusted === false ? {} : { trustedClientIp: opts.ip }),
    headers: {
      'user-agent': opts.userAgent,
      ...(opts.bearer ? { authorization: `Bearer ${opts.bearer}` } : {}),
    },
    get: () => undefined,
  } as any;
}

beforeAll(async () => {
  app = await createApp();
});

beforeEach(() => {
  vi.clearAllMocks();
  (verifyJwtWithKid as any).mockReset();

  (User.findOne as any).mockResolvedValue({
    id: 'user-1',
    email: 'test@example.com',
  });

  (getSystemConfig as any).mockResolvedValue({
    available_roles: ['user', 'admin'],
    default_roles: ['user'],
    access_token_ttl: '15m',
    refresh_token_ttl: '1h',
    session_idle_ttl: '8h',
    origins: ['http://localhost:5174'],
    login_methods: ['passkey', 'magic_link'],
    passkey_login_fallback_enabled: true,
  });
});

describe('GET /magic-link', () => {
  it('returns success message even if user not found', async () => {
    (User.findOne as any).mockResolvedValue(null);

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(200);
    expect(res.body.message).toContain('If an account exists');
  });

  it('creates magic link when user exists', async () => {
    (User.findOne as any).mockResolvedValue({
      id: 'user-1',
      email: 'test@example.com',
    });

    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({});

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(200);
    expect(MagicLinkToken.create).toHaveBeenCalled();
  });

  // Anyone who knows the address can start an attempt, so expiring every link for the
  // user let them void the one the owner was about to open.
  it("expires only the requesting attempt's earlier links", async () => {
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({});

    const res = await request(app).post('/magic-link');

    expect(res.status).toBe(200);
    expect(MagicLinkToken.update).toHaveBeenCalledWith(
      { expires_at: expect.any(Date) },
      { where: { user_id: 'user-1', attempt_id: 'attempt-1' } },
    );
  });

  it('returns external magic-link delivery payload without direct email delivery', async () => {
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });

    const res = await request(app)
      .get('/magic-link')
      .set('x-seamless-auth-delivery-mode', 'external')
      .set('x-seamless-service-token', await mintInternalServiceToken());

    expect(res.status).toBe(200);
    expect(sendMagicLinkEmail).not.toHaveBeenCalled();
    expect(res.body.delivery).toEqual({
      kind: 'magic_link_email',
      to: 'test@example.com',
      token: expect.any(String),
      magicLinkUrl: expect.stringContaining('http://localhost:5174/verify-magiclink?token='),
    });
    expect(res.body.delivery.magicLinkUrl).toContain(res.body.delivery.token);
  });

  it('builds the magic link from frontend_url when set, regardless of origins order', async () => {
    (getSystemConfig as any).mockResolvedValue({
      available_roles: ['user', 'admin'],
      default_roles: ['user'],
      access_token_ttl: '15m',
      refresh_token_ttl: '1h',
      session_idle_ttl: '8h',
      origins: ['http://localhost:3000', 'http://localhost:5001'],
      frontend_url: 'http://localhost:5001',
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: true,
    });
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });

    const res = await request(app)
      .get('/magic-link')
      .set('x-seamless-auth-delivery-mode', 'external')
      .set('x-seamless-service-token', await mintInternalServiceToken());

    expect(res.status).toBe(200);
    expect(res.body.delivery.magicLinkUrl).toContain(
      'http://localhost:5001/verify-magiclink?token=',
    );
  });

  it('sends the link to the verify page on a configured origin', async () => {
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });

    const res = await request(app)
      .get('/magic-link')
      .query({ redirectUri: 'http://localhost:5174/verify-magiclink' })
      .set('x-seamless-auth-delivery-mode', 'external')
      .set('x-seamless-service-token', await mintInternalServiceToken());

    expect(res.status).toBe(200);
    expect(res.body.delivery.magicLinkUrl).toContain(
      'http://localhost:5174/verify-magiclink?token=',
    );
    expect(res.body.delivery.magicLinkUrl).toContain(res.body.delivery.token);
  });

  it('refuses another path on a configured origin when no allowlist is set', async () => {
    const res = await request(app)
      .get('/magic-link')
      .query({ redirectUri: 'http://localhost:5174/app/magic' });

    expect(res.status).toBe(400);
    expect(MagicLinkToken.create).not.toHaveBeenCalled();
  });

  it('stores only hashes of the token and the fragment code it mails', async () => {
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });

    const res = await request(app)
      .post('/magic-link')
      .set('x-seamless-auth-delivery-mode', 'external')
      .set('x-seamless-service-token', await mintInternalServiceToken());

    const url = new URL(res.body.delivery.magicLinkUrl);
    const code = new URLSearchParams(url.hash.slice(1)).get('code');
    const created = (MagicLinkToken.create as any).mock.calls[0][0];

    expect(code).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(url.searchParams.has('code')).toBe(false);
    expect(created.code_hash).toBe(hashSha256(code!));
    expect(created.token_hash).toBe(hashSha256(res.body.delivery.token));
    expect(created.redirect_url).not.toContain('#');
  });

  it('refuses a requested target outside the configured origins', async () => {
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });

    const res = await request(app)
      .get('/magic-link')
      .query({ redirectUri: 'https://evil.example/steal' });

    expect(res.status).toBe(400);
    expect(res.body).toEqual({ error: 'Redirect URI is not allowed' });
    expect(sendMagicLinkEmail).not.toHaveBeenCalled();
  });

  it('rejects a redirectUri that is not a URL before it reaches the controller', async () => {
    const res = await request(app).get('/magic-link').query({ redirectUri: 'not-a-url' });

    expect(res.status).toBe(400);
    expect(sendMagicLinkEmail).not.toHaveBeenCalled();
  });

  it('returns an error when direct magic-link delivery fails', async () => {
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });
    (sendMagicLinkEmail as any).mockRejectedValue(new Error('delivery failed'));

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to deliver magic link');
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'magic_link_failed',
        metadata: { reason: 'Delivery failed' },
      }),
    );
  });

  it('rejects requests without identifiable device metadata', async () => {
    (User.findOne as any).mockResolvedValue({ id: 'user-1', email: 'test@example.com' });
    (hashDeviceFingerprint as any).mockReturnValueOnce({ ip_hash: null, user_agent_hash: null });

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(400);
    expect(res.body.error).toBe('Invalid device data');
    expect(MagicLinkToken.create).not.toHaveBeenCalled();
  });

  it('refuses a magic link to a passkey holder when fallback is off', async () => {
    (getSystemConfig as any).mockResolvedValue({
      origins: ['http://localhost:5174'],
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: false,
    });
    (Credential.count as any).mockResolvedValue(1);

    const requested = await request(app).get('/magic-link');
    const polled = await request(app).get('/magic-link/check');

    expect(requested.status).toBe(403);
    expect(requested.body.error).toBe('login_method_disabled');
    expect(polled.status).toBe(403);
    expect(MagicLinkToken.create).not.toHaveBeenCalled();
  });

  it('refuses magic links in phishing-resistant-only mode', async () => {
    (getSystemConfig as any).mockResolvedValue({
      origins: ['http://localhost:5174'],
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: true,
      phishing_resistant_only: true,
    });

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(403);
    expect(MagicLinkToken.create).not.toHaveBeenCalled();
  });

  it('rejects magic link requests when the method is disabled', async () => {
    (getSystemConfig as any).mockResolvedValue({
      origins: ['http://localhost:5174'],
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: true,
    });

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('login_method_disabled');
    expect(MagicLinkToken.create).not.toHaveBeenCalled();
  });
});

describe('GET /magic-link/verify/:token', () => {
  it('rejects missing token', async () => {
    const res = await request(app).get('/magic-link/verify/');

    expect(res.status).toBe(404); // route mismatch
  });

  it('rejects invalid token', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(null);

    const res = await request(app).get('/magic-link/verify/bad');

    expect(res.status).toBe(400);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link_failed',
        metadata: { reason: 'Invalid verification token' },
      }),
    );
  });

  it('rejects used token', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: new Date() }));

    const res = await request(app).get('/magic-link/verify/token');

    expect(res.status).toBe(400);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'magic_link_failed',
        metadata: { reason: 'Token already used' },
      }),
    );
  });

  it('rejects expired token', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ expires_at: new Date(Date.now() - 1000) }),
    );

    const res = await request(app).get('/magic-link/verify/token');

    expect(res.status).toBe(400);
  });

  // The token is all the query string carries, and a query string is what leaks. So a
  // verify never consumes, not even for the attempt that asked: that attempt belongs to
  // whoever requested the link, who need not be the person reading the email.
  it('does not consume a link opened by the requesting attempt, and says so', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (verifyJwtWithKid as any).mockResolvedValue({ jti: 'attempt-1' });

    const res = await request(app)
      .get('/magic-link/verify/token')
      .set('Authorization', 'Bearer pre-auth');

    expect(res.status).toBe(409);
    expect(res.body).toEqual(
      expect.objectContaining({ error: 'confirmation_required', sameDevice: true }),
    );
    expect(verifyJwtWithKid).toHaveBeenCalledWith('pre-auth', 'ephemeral');
    expect(MagicLinkToken.update).not.toHaveBeenCalled();
  });

  it('asks for confirmation when opened on another device, without consuming the link', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ ip_hash: 'a-different-device', user_agent_hash: 'another-ua' }),
    );

    const res = await request(app).get('/magic-link/verify/token');

    expect(res.status).toBe(409);
    expect(res.body).toEqual({
      error: 'confirmation_required',
      message: expect.any(String),
      sameDevice: false,
      requestedFrom: { deviceClass: 'macos', requestedAt: '2026-10-16T12:00:00.000Z' },
    });
    expect(MagicLinkToken.update).not.toHaveBeenCalled();
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'magic_link_confirmation_required',
        metadata: { sameDevice: false },
      }),
    );
  });

  it('reports another device when the bearer belongs to another attempt, even on a matching fingerprint', async () => {
    // hashDeviceFingerprint is mocked to the hashes buildMagicLink uses, so this link
    // matches the request's fingerprint.
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (verifyJwtWithKid as any).mockResolvedValue({ jti: 'attempt-2' });
    const res = directRes();

    await verifyMagicLink(
      directVerifyReq({ ip: '203.0.113.7', userAgent: 'same-browser', bearer: 'other' }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ sameDevice: false }));
    expect(MagicLinkToken.update).not.toHaveBeenCalled();
  });

  it('falls back to the IP and user agent when no valid bearer is forwarded', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (verifyJwtWithKid as any).mockResolvedValue(null);
    const res = directRes();

    await verifyMagicLink(
      directVerifyReq({ ip: '203.0.113.7', userAgent: 'same-browser', bearer: 'expired' }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ sameDevice: true }));
    expect(MagicLinkToken.update).not.toHaveBeenCalled();
  });

  it('treats a bearer that fails to verify like no bearer at all', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ ip_hash: 'a-different-device', user_agent_hash: 'another-ua' }),
    );
    (verifyJwtWithKid as any).mockRejectedValue(new Error('bad signature'));
    const res = directRes();

    await verifyMagicLink(
      directVerifyReq({ ip: '203.0.113.7', userAgent: 'other-browser', bearer: 'forged' }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ sameDevice: false }));
  });

  // Behind an adapter that does not forward the client context, every request carries
  // the adapter's own address and user agent, so a matching fingerprint proves nothing.
  it('reports another device on a matching fingerprint no adapter vouched for', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    const res = directRes();

    await verifyMagicLink(
      directVerifyReq({ ip: '10.0.0.5', userAgent: 'node', trusted: false }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith(expect.objectContaining({ sameDevice: false }));
  });

  it('refuses a link created before attempt binding', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ attempt_id: null }));

    const res = await request(app).get('/magic-link/verify/token');

    expect(res.status).toBe(400);
    expect(MagicLinkToken.update).not.toHaveBeenCalled();
  });

  it('rejects verification when the token param is empty (direct invocation)', async () => {
    const res: any = {};
    res.status = vi.fn().mockReturnValue(res);
    res.json = vi.fn().mockReturnValue(res);

    await verifyMagicLink({ params: {} } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Missing verification token' });
  });

  it('rejects token verification when magic links are disabled', async () => {
    (getSystemConfig as any).mockResolvedValue({
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: true,
    });

    const res = await request(app).get('/magic-link/verify/token');

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('login_method_disabled');
    expect(MagicLinkToken.findOne).not.toHaveBeenCalled();
  });
});

describe('POST /magic-link/verify/:token/confirm', () => {
  it('consumes a link opened on another device once the person approves with its code', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ ip_hash: 'a-different-device', user_agent_hash: 'another-ua' }),
    );
    (MagicLinkToken.update as any).mockResolvedValue([1]);

    const res = await request(app).post('/magic-link/verify/token/confirm').send({ code: CODE });

    expect(res.status).toBe(200);
    expect(res.body).toEqual({ message: 'Success' });
    expect(MagicLinkToken.update).toHaveBeenCalledWith(
      { used_at: expect.any(Date) },
      { where: { id: 'link-1', used_at: null } },
    );
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link_success',
        metadata: { reason: 'Magic link token consumed', confirmation: 'confirmed' },
      }),
    );
  });

  it('records a same-device confirmation as such', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (verifyJwtWithKid as any).mockResolvedValue({ jti: 'attempt-1' });

    const res = await request(app)
      .post('/magic-link/verify/token/confirm')
      .set('Authorization', 'Bearer pre-auth')
      .send({ code: CODE });

    expect(res.status).toBe(200);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link_success',
        metadata: { reason: 'Magic link token consumed', confirmation: 'same_device' },
      }),
    );
  });

  // What a leaked query string hands an attacker: the token, and the requesting attempt
  // when they asked for the link themselves. Neither is enough without the code.
  it('refuses the requesting attempt that has the token but not the code', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (verifyJwtWithKid as any).mockResolvedValue({ jti: 'attempt-1' });

    const res = await request(app)
      .post('/magic-link/verify/token/confirm')
      .set('Authorization', 'Bearer pre-auth')
      .send({ code: 'guessed' });

    expect(res.status).toBe(400);
    expect(MagicLinkToken.update).not.toHaveBeenCalledWith(
      { used_at: expect.any(Date) },
      expect.anything(),
    );
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link_failed',
        metadata: { reason: 'Invalid confirmation code' },
      }),
    );
  });

  it('spends the link after a wrong code, so it cannot be guessed at', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (MagicLinkToken.update as any).mockResolvedValue([1]);

    await request(app).post('/magic-link/verify/token/confirm').send({ code: 'wrong' });

    expect(MagicLinkToken.update).toHaveBeenCalledWith(
      { expires_at: expect.any(Date) },
      { where: { id: 'link-1', used_at: null } },
    );
  });

  it('refuses a confirm with no code before it reaches the link', async () => {
    const res = await request(app).post('/magic-link/verify/token/confirm').send({});

    expect(res.status).toBe(400);
    expect(MagicLinkToken.findOne).not.toHaveBeenCalled();
  });

  it('refuses a link mailed before codes existed', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ code_hash: null }));
    (MagicLinkToken.update as any).mockResolvedValue([1]);

    const res = await request(app).post('/magic-link/verify/token/confirm').send({ code: CODE });

    expect(res.status).toBe(400);
    expect(MagicLinkToken.update).not.toHaveBeenCalledWith(
      { used_at: expect.any(Date) },
      expect.anything(),
    );
  });

  it('refuses a link that is already used', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: new Date() }));

    const res = await request(app).post('/magic-link/verify/token/confirm').send({ code: CODE });

    expect(res.status).toBe(400);
    expect(MagicLinkToken.update).not.toHaveBeenCalled();
  });

  it('refuses an expired link', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ expires_at: new Date(Date.now() - 1000) }),
    );

    const res = await request(app).post('/magic-link/verify/token/confirm').send({ code: CODE });

    expect(res.status).toBe(400);
  });

  it('rejects a missing token (direct invocation)', async () => {
    const res = directRes();

    await confirmMagicLink({ params: {}, body: { code: CODE } } as any, res);

    expect(res.status).toHaveBeenCalledWith(400);
  });

  it('returns 500 when the link cannot be atomically consumed', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink());
    (MagicLinkToken.update as any).mockResolvedValue([0]);

    const res = await request(app).post('/magic-link/verify/token/confirm').send({ code: CODE });

    expect(res.status).toBe(500);
    expect(res.body.error).toBe('Failed to use token');
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link_failed',
        metadata: { reason: 'Failed to consume token' },
      }),
    );
  });
});

describe('GET /magic-link/check', () => {
  it('returns 400 when user not found', async () => {
    (User.findOne as any).mockResolvedValue(null);

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(400);
  });

  it('returns 204 when no active token is found', async () => {
    (User.findOne as any).mockResolvedValue({ id: 'user-1', email: 'test@example.com' });
    (MagicLinkToken.findOne as any).mockResolvedValue(null);

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(204);
    expect(AuthEventService.log).not.toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'magic_link_failed',
        metadata: { reason: 'No active token found while polling' },
      }),
    );
  });

  it('returns 204 when not yet verified', async () => {
    (User.findOne as any).mockResolvedValue({ id: 'user-1', email: 'test@example.com' });

    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: null }));

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(204);
  });

  it('answers 204 when the polling fingerprint does not match the pending link', async () => {
    (User.findOne as any).mockResolvedValue({ id: 'user-1', email: 'test@example.com' });
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ ip_hash: 'different-ip-hash', used_at: null }),
    );

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(204);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'login_suspicious',
        metadata: { reason: 'Polling device IP mismatch', flow: 'magic_link' },
      }),
    );
    expect(Session.create).not.toHaveBeenCalled();
  });

  it('answers 204 when the polling user-agent does not match the pending link', async () => {
    (User.findOne as any).mockResolvedValue({ id: 'user-1', email: 'test@example.com' });
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({ user_agent_hash: 'different-ua-hash', used_at: null }),
    );

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(204);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'login_suspicious',
        metadata: { reason: 'Polling device user agent mismatch', flow: 'magic_link' },
      }),
    );
    expect(Session.create).not.toHaveBeenCalled();
  });

  it('rejects polling when magic links are disabled', async () => {
    (getSystemConfig as any).mockResolvedValue({
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: true,
    });

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('login_method_disabled');
    expect(User.findOne).not.toHaveBeenCalled();
  });

  it('polls with 204 and an empty body while waiting (regression: previously 500)', async () => {
    // The exact bug that created this branch: polling before confirmation returned 500,
    // breaking the CLI starter sign-in. It must return 204 (No Content), never 500.
    (User.findOne as any).mockResolvedValue({ id: 'user-1', email: 'test@example.com' });
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: null }));

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(204);
    expect(res.status).not.toBe(500);
    expect(res.text).toBe('');
  });
});

it('creates session when magic link completed', async () => {
  const user = {
    id: 'user-1',
    email: 'test@example.com',
    roles: ['user'],
    save: vi.fn(),
    update: vi.fn(),
    reload: vi.fn(),
  };

  (User.findOne as any).mockResolvedValue(user);

  (MagicLinkToken.findOne as any).mockResolvedValue(
    buildMagicLink({
      used_at: new Date(),
      expires_at: new Date(Date.now() + 100000),
      ip_hash: 'ip',
      user_agent_hash: 'ua',
    }),
  );

  (MagicLinkToken.update as any).mockResolvedValue([1]);
  (Session.create as any).mockResolvedValue({ id: 'session-1' });

  (generateRefreshToken as any).mockReturnValue('refresh-token');
  (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
  (signAccessToken as any).mockResolvedValue('access-token');

  const res = await request(app).get('/magic-link/check');

  expect(res.status).toBe(200);
  expect(res.body).toEqual(
    expect.objectContaining({
      message: 'Success',
      token: 'access-token',
      refreshToken: 'refresh-token',
      sub: 'user-1',
      roles: ['user'],
      ttl: 900,
      refreshTtl: 3600,
    }),
  );
});

it('answers 503 when a fail-closed pre_token hook cannot be used, and creates no session', async () => {
  const hook = await startHookServer(500, {});
  try {
    (LoginHook.findByPk as any).mockImplementation(async (trigger: string) =>
      trigger === 'pre_token' ? buildLoginHook({ trigger, url: hook.url }) : null,
    );
    const user = {
      id: 'user-1',
      email: 'test@example.com',
      roles: ['user'],
      save: vi.fn(),
      update: vi.fn(),
      reload: vi.fn(),
    };
    (User.findOne as any).mockResolvedValue(user);
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({
        used_at: new Date(),
        expires_at: new Date(Date.now() + 100000),
        ip_hash: 'ip',
        user_agent_hash: 'ua',
      }),
    );
    (MagicLinkToken.update as any).mockResolvedValue([1]);

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(503);
    expect(res.body).toEqual({ error: 'login_hook_unavailable' });
    expect(Session.create).not.toHaveBeenCalled();
    expect(user.update).not.toHaveBeenCalled();
    expect(hook.received).toHaveLength(1);
  } finally {
    await hook.close();
  }
});

describe('magic link attempt binding and redemption', () => {
  const completedUser = () => ({
    id: 'user-1',
    email: 'test@example.com',
    roles: ['user'],
    save: vi.fn(),
    update: vi.fn(),
    reload: vi.fn(),
  });

  it('stores the requesting attempt on the link', async () => {
    (sendMagicLinkEmail as any).mockResolvedValue(undefined);
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });

    const res = await request(app).get('/magic-link');

    expect(res.status).toBe(200);
    expect(MagicLinkToken.create).toHaveBeenCalledWith(
      expect.objectContaining({ attempt_id: 'attempt-1' }),
    );
  });

  function mockConfirmedLink() {
    (MagicLinkToken.findOne as any).mockResolvedValue(
      buildMagicLink({
        used_at: new Date(),
        expires_at: new Date(Date.now() + 100000),
        ip_hash: 'ip',
        user_agent_hash: 'ua',
      }),
    );
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (signAccessToken as any).mockResolvedValue('access-token');
  }

  it('claims an unverified account and drops a phone another attempt verified', async () => {
    const user = {
      ...completedUser(),
      verified: false,
      emailVerified: false,
      phone: '+15550100',
      phoneVerified: true,
      phoneVerifiedAttemptId: 'attempt-other',
    };
    (User.findOne as any).mockResolvedValue(user);
    mockConfirmedLink();

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(200);
    expect(user).toEqual(
      expect.objectContaining({
        verified: true,
        emailVerified: true,
        phone: null,
        phoneVerified: false,
        phoneVerifiedAttemptId: null,
      }),
    );
    expect(user.reload).toHaveBeenCalledWith(expect.objectContaining({ lock: true }));
    expect(user.save).toHaveBeenCalled();
    expect(OneTimeCode.destroy).toHaveBeenCalledWith({
      where: { userId: user.id, attemptKey: { [Op.ne]: expect.stringMatching(/^attempt:/) } },
      transaction: expect.anything(),
    });
  });

  it('decides the claim from the locked row, not the copy loaded before it', async () => {
    const user = {
      ...completedUser(),
      verified: false,
      emailVerified: false,
      phone: '+15550100',
      phoneVerified: true,
      phoneVerifiedAttemptId: 'attempt-other',
    };
    // Another request claimed the account between this poll's read and its lock.
    user.reload.mockImplementationOnce(async () => {
      Object.assign(user, { verified: true, emailVerified: true, phoneVerifiedAttemptId: null });
    });
    (User.findOne as any).mockResolvedValue(user);
    mockConfirmedLink();

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(200);
    expect(user).toEqual(expect.objectContaining({ phone: '+15550100', phoneVerified: true }));
    expect(user.save).not.toHaveBeenCalled();
    expect(OneTimeCode.destroy).not.toHaveBeenCalled();
  });

  it('keeps a phone the same attempt verified', async () => {
    const user = {
      ...completedUser(),
      verified: false,
      emailVerified: false,
      phone: '+15550100',
      phoneVerified: true,
      phoneVerifiedAttemptId: 'attempt-1',
    };
    (User.findOne as any).mockResolvedValue(user);
    mockConfirmedLink();

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(200);
    expect(user).toEqual(
      expect.objectContaining({ verified: true, phone: '+15550100', phoneVerified: true }),
    );
  });

  it('leaves an already verified account as it is', async () => {
    const user = {
      ...completedUser(),
      verified: true,
      emailVerified: true,
      phone: '+15550100',
      phoneVerified: true,
      phoneVerifiedAttemptId: null,
    };
    (User.findOne as any).mockResolvedValue(user);
    mockConfirmedLink();

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(200);
    expect(user).toEqual(expect.objectContaining({ phone: '+15550100', phoneVerified: true }));
  });

  it('looks the link up by the polling attempt, not only by user', async () => {
    (MagicLinkToken.findOne as any).mockResolvedValue(null);

    const res = await request(app).get('/magic-link/check');

    expect(res.status).toBe(204);
    expect(MagicLinkToken.findOne).toHaveBeenCalledWith({
      where: expect.objectContaining({ user_id: 'user-1', attempt_id: 'attempt-1' }),
    });
  });

  it('issues the session once and answers later checks without one', async () => {
    (User.findOne as any).mockResolvedValue(completedUser());
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: new Date() }));
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (signAccessToken as any).mockResolvedValue('access-token');

    (MagicLinkToken.update as any).mockResolvedValueOnce([1]);
    const first = await request(app).get('/magic-link/check');

    (MagicLinkToken.update as any).mockResolvedValueOnce([0]);
    const second = await request(app).get('/magic-link/check');

    expect(first.status).toBe(200);
    expect(first.body.token).toBe('access-token');
    expect(second.status).toBe(200);
    expect(second.body).toEqual({ message: 'Success' });
    expect(Session.create).toHaveBeenCalledTimes(1);
    expect(MagicLinkToken.update).toHaveBeenCalledWith(
      { redeemed_at: expect.any(Date) },
      { where: { id: 'link-1', redeemed_at: null } },
    );
  });
});

describe('magic link without an attempt id', () => {
  const directReq = () =>
    ({
      user: { id: 'user-1', email: 'test@example.com' },
      ip: '127.0.0.1',
      headers: { 'user-agent': 'test-agent' },
      query: {},
      get: () => undefined,
    }) as any;

  it('refuses to create a link that no poll could collect', async () => {
    const res = directRes();

    await requestMagicLink(directReq(), res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'login_suspicious',
        metadata: { reason: 'Ephemeral token has no attempt id', flow: 'magic_link' },
      }),
    );
    expect(MagicLinkToken.create).not.toHaveBeenCalled();
  });

  it('refuses to poll without an attempt to match', async () => {
    const res = directRes();

    await pollMagicLinkConfirmation(directReq(), res);

    expect(res.status).toHaveBeenCalledWith(400);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        type: 'login_suspicious',
        metadata: { reason: 'Ephemeral token has no attempt id', flow: 'magic_link' },
      }),
    );
    expect(MagicLinkToken.findOne).not.toHaveBeenCalled();
    expect(Session.create).not.toHaveBeenCalled();
  });
});

describe('magic link full sign-in sequence (regression)', () => {
  it('request -> poll(waiting) -> verify -> poll issues a session', async () => {
    const user = {
      id: 'user-1',
      email: 'test@example.com',
      roles: ['user'],
      save: vi.fn(),
      update: vi.fn(),
      reload: vi.fn(),
    };
    (User.findOne as any).mockResolvedValue(user);
    // clearAllMocks (beforeEach) clears calls but not implementations, so reset the
    // delivery mock another test may have left rejecting.
    (sendMagicLinkEmail as any).mockResolvedValue(undefined);

    // 1) Request the link
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (MagicLinkToken.create as any).mockResolvedValue({ id: 'link-1' });
    const requestRes = await request(app).get('/magic-link');
    expect(requestRes.status).toBe(200);

    // 2) Poll before the link is verified -> 204 (still waiting), not 500
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: null }));
    const pendingPoll = await request(app).get('/magic-link/check');
    expect(pendingPoll.status).toBe(204);

    // 3) Open the link, then confirm it with the code from its fragment (marks it used)
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: null }));
    (MagicLinkToken.update as any).mockResolvedValue([1]);
    (verifyJwtWithKid as any).mockResolvedValue({ jti: 'attempt-1' });
    const verifyRes = await request(app)
      .get('/magic-link/verify/token')
      .set('Authorization', 'Bearer pre-auth');
    expect(verifyRes.status).toBe(409);
    expect(verifyRes.body.sameDevice).toBe(true);
    const confirmRes = await request(app)
      .post('/magic-link/verify/token/confirm')
      .set('Authorization', 'Bearer pre-auth')
      .send({ code: CODE });
    expect(confirmRes.status).toBe(200);

    // 4) Poll after verification -> session issued
    (MagicLinkToken.findOne as any).mockResolvedValue(buildMagicLink({ used_at: new Date() }));
    (Session.create as any).mockResolvedValue({ id: 'session-1' });
    (generateRefreshToken as any).mockReturnValue('refresh-token');
    (createRefreshTokenLookup as any).mockReturnValue('refresh-lookup');
    (signAccessToken as any).mockResolvedValue('access-token');

    const completedPoll = await request(app).get('/magic-link/check');
    expect(completedPoll.status).toBe(200);
    expect(completedPoll.body).toEqual(
      expect.objectContaining({
        message: 'Success',
        token: 'access-token',
        refreshToken: 'refresh-token',
        sub: 'user-1',
      }),
    );
  });
});
