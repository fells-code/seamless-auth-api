import { beforeEach, describe, expect, it, vi } from 'vitest';

import { mintInternalServiceToken } from '../../factories/serviceTokenFactory.js';

const reissueEphemeralTokenMock = vi.fn();
const authEventLogMock = vi.fn();
const issueSessionAndRespondMock = vi.fn(async () => true);
const generateEmailOTPMock = vi.fn();
const generatePhoneOTPMock = vi.fn();
const verifyEmailOTPMock = vi.fn();
const verifyPhoneOTPMock = vi.fn();
const hasPendingOtpMock = vi.fn();
const getSystemConfigMock = vi.fn();
const isValidEmailMock = vi.fn();
const isValidPhoneNumberMock = vi.fn();
const normalizePhoneNumberMock = vi.fn();
const rejectIfUserLockedMock = vi.fn();
const loggerMock = {
  info: vi.fn(),
  warn: vi.fn(),
  error: vi.fn(),
  debug: vi.fn(),
};

vi.mock('../../../src/lib/token.js', () => ({
  reissueEphemeralToken: reissueEphemeralTokenMock,
}));

vi.mock('../../../src/services/authEventService.js', () => ({
  AuthEventService: {
    log: authEventLogMock,
    refreshTokenFailed: vi.fn(),
    requestSuspicious: vi.fn(),
    requestSuspiciousContext: vi.fn(),
  },
}));

vi.mock('../../../src/services/sessionIssuance.js', () => ({
  issueSessionAndRespond: issueSessionAndRespondMock,
}));

vi.mock('../../../src/services/lockoutPolicyService.js', () => ({
  rejectIfUserLocked: rejectIfUserLockedMock,
}));

vi.mock('../../../src/config/getSystemConfig.js', () => ({
  getSystemConfig: getSystemConfigMock,
}));

vi.mock('../../../src/utils/otp.js', () => ({
  generateEmailOTP: generateEmailOTPMock,
  generatePhoneOTP: generatePhoneOTPMock,
  verifyEmailOTP: verifyEmailOTPMock,
  verifyPhoneOTP: verifyPhoneOTPMock,
  hasPendingOtp: hasPendingOtpMock,
}));

vi.mock('../../../src/utils/utils.js', () => ({
  isValidEmail: isValidEmailMock,
  isValidPhoneNumber: isValidPhoneNumberMock,
  normalizePhoneNumber: normalizePhoneNumberMock,
}));

vi.mock('../../../src/utils/logger.js', () => ({
  default: () => loggerMock,
}));

type MockUser = {
  id: string;
  email: string;
  phone: string | null;
  roles: string[];
  verified?: boolean;
  emailVerified?: boolean;
  phoneVerified?: boolean;
  update: ReturnType<typeof vi.fn>;
};

function buildUser(overrides: Partial<MockUser> = {}): MockUser {
  return {
    id: 'user-1',
    email: 'test@example.com',
    phone: '+14155552671',
    roles: ['user'],
    verified: true,
    emailVerified: true,
    phoneVerified: true,
    update: vi.fn(),
    ...overrides,
  };
}

/** An account registration has created but not yet claimed. */
function unclaimedUser(overrides: Partial<MockUser> = {}): MockUser {
  return buildUser({ verified: false, emailVerified: false, phoneVerified: false, ...overrides });
}

function buildReq(user: MockUser, overrides: Record<string, unknown> = {}) {
  const headers: Record<string, string> = {
    ...(overrides.headers as Record<string, string> | undefined),
  };

  return {
    body: {},
    headers,
    get: vi.fn((name: string) => headers[name.toLowerCase()] ?? headers[name] ?? undefined),
    user,
    ...overrides,
  } as any;
}

function buildRes() {
  const res: any = {};
  res.status = vi.fn().mockReturnValue(res);
  res.json = vi.fn().mockReturnValue(res);
  return res;
}

async function loadOtpController() {
  vi.resetModules();
  return import('../../../src/controllers/otp.js');
}

beforeEach(() => {
  vi.clearAllMocks();
  vi.unstubAllEnvs();

  reissueEphemeralTokenMock.mockResolvedValue('ephemeral-token');
  generatePhoneOTPMock.mockResolvedValue('654321');
  generateEmailOTPMock.mockResolvedValue('ABCDEF');
  // A code is waiting on the request's attempt unless a test says otherwise.
  hasPendingOtpMock.mockResolvedValue(true);
  getSystemConfigMock.mockResolvedValue({
    login_methods: ['passkey', 'magic_link', 'email_otp', 'phone_otp'],
    passkey_login_fallback_enabled: true,
  });
  isValidPhoneNumberMock.mockReturnValue(true);
  normalizePhoneNumberMock.mockReturnValue('+14155552671');
  isValidEmailMock.mockReturnValue(true);
  rejectIfUserLockedMock.mockResolvedValue(false);
});

describe('otp controller', () => {
  it('returns external phone OTP delivery payload', async () => {
    const { sendPhoneOTP } = await loadOtpController();
    const user = buildUser();
    const req = buildReq(user, {
      headers: {
        'x-seamless-auth-delivery-mode': 'external',
        'x-seamless-service-token': await mintInternalServiceToken(),
      },
    });
    const res = buildRes();

    await sendPhoneOTP(req, res);

    expect(generatePhoneOTPMock).toHaveBeenCalledWith(user, req, { sendMessage: false });
    expect(reissueEphemeralTokenMock).toHaveBeenCalledWith(user.id, req);
    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json).toHaveBeenCalledWith({
      message: 'success',
      token: 'ephemeral-token',
      delivery: {
        kind: 'otp_sms',
        to: '+14155552671',
        token: '654321',
      },
    });
  });

  it('rejects phone OTP requests when the user phone is missing', async () => {
    const { sendPhoneOTP } = await loadOtpController();
    const user = buildUser({ phone: null });
    const req = buildReq(user);
    const res = buildRes();

    await sendPhoneOTP(req, res);

    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: user.id,
        type: 'otp_suspicious',
      }),
    );
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid data' });
  });

  it('rejects email OTP requests when the email is invalid', async () => {
    const { sendEmailOTP } = await loadOtpController();
    const user = buildUser({ email: 'bad-email' });
    const req = buildReq(user);
    const res = buildRes();
    isValidEmailMock.mockReturnValue(false);

    await sendEmailOTP(req, res);

    expect(generateEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid data.' });
  });

  it('returns external email OTP delivery payload', async () => {
    const { sendEmailOTP } = await loadOtpController();
    const user = buildUser();
    const req = buildReq(user, {
      headers: {
        'x-seamless-auth-delivery-mode': 'external',
        'x-seamless-service-token': await mintInternalServiceToken(),
      },
    });
    const res = buildRes();

    await sendEmailOTP(req, res);

    expect(generateEmailOTPMock).toHaveBeenCalledWith(user, req, { sendMessage: false });
    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json).toHaveBeenCalledWith({
      message: 'success',
      token: 'ephemeral-token',
      delivery: {
        kind: 'otp_email',
        to: user.email,
        token: 'ABCDEF',
      },
    });
  });

  it('rejects disabled login email OTP generation', async () => {
    const { sendLoginEmailOTP } = await loadOtpController();
    const user = buildUser();
    const req = buildReq(user);
    const res = buildRes();

    getSystemConfigMock.mockResolvedValue({
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: true,
    });

    await sendLoginEmailOTP(req, res);

    expect(generateEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
  });

  it('returns 401 when no phone code is waiting on this attempt', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const user = buildUser({ verified: false });
    const req = buildReq(user, {
      body: { verificationToken: '123456' },
    });
    const res = buildRes();
    hasPendingOtpMock.mockResolvedValue(false);

    await verifyPhoneNumber(req, res);

    expect(hasPendingOtpMock).toHaveBeenCalledWith(user, 'phone', req);
    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns success without issuing a session when phone verification is partial', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const verifiedUser = buildUser({
      phoneVerified: true,
      emailVerified: false,
      verified: false,
    });
    const req = buildReq(buildUser({ verified: false, phoneVerified: false }), {
      body: { verificationToken: '123456' },
    });
    const res = buildRes();

    verifyPhoneOTPMock.mockResolvedValue({
      user: verifiedUser,
      verified: true,
    });

    await verifyPhoneNumber(req, res);

    expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
    expect(res.json).toHaveBeenCalledWith({ message: 'Success' });
  });

  it('issues a session when login phone verification fully verifies the user', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const verifiedUser = buildUser();
    const req = buildReq(buildUser(), {
      body: { verificationToken: '123456' },
    });
    const res = buildRes();

    verifyPhoneOTPMock.mockResolvedValue({
      user: verifiedUser,
      verified: true,
    });

    await verifyLoginPhoneNumber(req, res);

    expect(issueSessionAndRespondMock).toHaveBeenCalledWith({
      method: 'phone_otp',
      user: {
        id: verifiedUser.id,
        email: verifiedUser.email,
        phone: verifiedUser.phone,
        roles: verifiedUser.roles,
      },
      req,
      res,
      extraFields: {},
    });
    expect(verifiedUser.update).toHaveBeenCalledWith({
      lastLogin: expect.any(Date),
    });
    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'verify_otp_success', metadata: { channel: 'sms' } }),
    );
  });

  it('rejects disabled login phone OTP verification', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const req = buildReq(buildUser(), {
      body: { verificationToken: '123456' },
    });
    const res = buildRes();

    getSystemConfigMock.mockResolvedValue({
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: true,
    });

    await verifyLoginPhoneNumber(req, res);

    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
  });

  it('returns 401 when login phone verification fails', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const failingUser = buildUser();
    const req = buildReq(buildUser(), {
      body: { verificationToken: '123456' },
    });
    const res = buildRes();

    verifyPhoneOTPMock.mockResolvedValue({
      user: failingUser,
      verified: false,
    });

    await verifyLoginPhoneNumber(req, res);

    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: failingUser.id,
        type: 'verify_otp_failed',
      }),
    );
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('issues a session when email verification fully verifies the user', async () => {
    const { verifyEmail } = await loadOtpController();
    const verifiedUser = buildUser();
    const req = buildReq(buildUser({ verified: false, emailVerified: false }), {
      body: { verificationToken: 'EMAILOTP' },
    });
    const res = buildRes();

    verifyEmailOTPMock.mockResolvedValue({
      user: verifiedUser,
      verified: true,
    });

    await verifyEmail(req, res);

    expect(issueSessionAndRespondMock).toHaveBeenCalledWith({
      method: 'email_otp',
      accountVerification: true,
      user: {
        id: verifiedUser.id,
        email: verifiedUser.email,
        phone: verifiedUser.phone,
        roles: verifiedUser.roles,
      },
      req,
      res,
      extraFields: {},
    });
    expect(verifiedUser.update).toHaveBeenCalledWith({
      lastLogin: expect.any(Date),
    });
  });

  it('returns 401 when login email verification fails after lookup succeeds', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const failingUser = buildUser();
    const req = buildReq(buildUser(), {
      body: { verificationToken: 'EMAILOTP' },
    });
    const res = buildRes();

    verifyEmailOTPMock.mockResolvedValue({
      user: failingUser,
      verified: false,
    });

    await verifyLoginEmail(req, res);

    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: failingUser.id,
        type: 'verify_otp_failed',
      }),
    );
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('rejects disabled login email OTP verification', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const req = buildReq(buildUser(), {
      body: { verificationToken: 'EMAILOTP' },
    });
    const res = buildRes();

    getSystemConfigMock.mockResolvedValue({
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: true,
    });

    await verifyLoginEmail(req, res);

    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(403);
    expect(res.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
  });

  it('returns 401 when the login email verification token is missing', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const req = buildReq(buildUser(), { body: {} });
    const res = buildRes();

    await verifyLoginEmail(req, res);

    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({ userId: 'user-1', type: 'verify_otp_suspicious' }),
    );
  });

  it('returns 401 when the login email is missing on the user', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const req = buildReq(buildUser({ email: null as unknown as string }), {
      body: { verificationToken: 'EMAILOTP' },
    });
    const res = buildRes();

    await verifyLoginEmail(req, res);

    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns success without a session when login email verification is partial', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const partialUser = buildUser({ emailVerified: true, verified: false });
    const req = buildReq(buildUser(), {
      body: { verificationToken: 'EMAILOTP' },
    });
    const res = buildRes();

    verifyEmailOTPMock.mockResolvedValue({ user: partialUser, verified: true });

    await verifyLoginEmail(req, res);

    expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
    expect(res.json).toHaveBeenCalledWith({ message: 'Success' });
  });

  it('issues a session when login email verification fully verifies the user', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const verifiedUser = buildUser();
    const req = buildReq(buildUser(), {
      body: { verificationToken: 'EMAILOTP' },
    });
    const res = buildRes();

    verifyEmailOTPMock.mockResolvedValue({ user: verifiedUser, verified: true });

    await verifyLoginEmail(req, res);

    expect(issueSessionAndRespondMock).toHaveBeenCalledWith({
      method: 'email_otp',
      user: {
        id: verifiedUser.id,
        email: verifiedUser.email,
        phone: verifiedUser.phone,
        roles: verifiedUser.roles,
      },
      req,
      res,
      extraFields: {},
    });
    expect(verifiedUser.update).toHaveBeenCalledWith({ lastLogin: expect.any(Date) });
    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: verifiedUser.id,
        type: 'verify_otp_success',
        metadata: expect.objectContaining({ channel: 'email' }),
      }),
    );
  });

  it.each([
    ['verifyLoginPhoneNumber', 'phone', {}],
    ['verifyEmail', 'email', { verified: false, emailVerified: false }],
    ['verifyLoginEmail', 'email', {}],
  ] as const)(
    '%s stops after a login hook refuses the sign-in',
    async (handler, channel, requestUser) => {
      const controller: any = await loadOtpController();
      const verifiedUser = buildUser();
      const req = buildReq(buildUser(requestUser), { body: { verificationToken: '123456' } });
      (channel === 'phone' ? verifyPhoneOTPMock : verifyEmailOTPMock).mockResolvedValue({
        user: verifiedUser,
        verified: true,
      });
      issueSessionAndRespondMock.mockResolvedValueOnce(false);

      await controller[handler](req, buildRes());

      expect(issueSessionAndRespondMock).toHaveBeenCalled();
      expect(verifiedUser.update).not.toHaveBeenCalled();
    },
  );

  it('asks a user with no passkey to enroll one when the tenant prompts for it', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const { Credential } = await import('../../../src/models/credentials.js');
    const verifiedUser = buildUser();
    const req = buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } });
    const res = buildRes();

    getSystemConfigMock.mockResolvedValue({
      login_methods: ['passkey', 'email_otp'],
      passkey_login_fallback_enabled: true,
      prompt_passkey_enrollment: true,
    });
    vi.mocked(Credential.count).mockResolvedValue(0 as never);
    verifyEmailOTPMock.mockResolvedValue({ user: verifiedUser, verified: true });

    await verifyLoginEmail(req, res);

    expect(issueSessionAndRespondMock).toHaveBeenCalledWith(
      expect.objectContaining({ extraFields: { nextStep: 'enroll_passkey' } }),
    );
  });

  it('rejects phone OTP when the number is not valid', async () => {
    const { sendPhoneOTP } = await loadOtpController();
    const res = buildRes();
    isValidPhoneNumberMock.mockReturnValue(false);

    await sendPhoneOTP(buildReq(buildUser()), res);

    expect(generatePhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid data' });
    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({ type: 'otp_suspicious' }),
    );
  });

  it('returns 500 when phone OTP generation throws an Error', async () => {
    const { sendPhoneOTP } = await loadOtpController();
    const res = buildRes();
    generatePhoneOTPMock.mockRejectedValue(new Error('sms down'));

    await sendPhoneOTP(buildReq(buildUser()), res);

    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: 'Internal server error' });
  });

  it('returns 500 when phone OTP generation throws a non-Error', async () => {
    const { sendPhoneOTP } = await loadOtpController();
    const res = buildRes();
    generatePhoneOTPMock.mockRejectedValue('boom');

    await sendPhoneOTP(buildReq(buildUser()), res);

    expect(res.status).toHaveBeenCalledWith(500);
  });

  it('rejects email OTP when the email is missing', async () => {
    const { sendEmailOTP } = await loadOtpController();
    const res = buildRes();

    await sendEmailOTP(buildReq(buildUser({ email: null as unknown as string })), res);

    expect(generateEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid data.' });
  });

  it('returns 500 when email OTP generation throws an Error', async () => {
    const { sendEmailOTP } = await loadOtpController();
    const res = buildRes();
    generateEmailOTPMock.mockRejectedValue(new Error('smtp down'));

    await sendEmailOTP(buildReq(buildUser()), res);

    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: 'Internal server error' });
  });

  it('returns 500 when email OTP generation throws a non-Error', async () => {
    const { sendEmailOTP } = await loadOtpController();
    const res = buildRes();
    generateEmailOTPMock.mockRejectedValue('boom');

    await sendEmailOTP(buildReq(buildUser()), res);

    expect(res.status).toHaveBeenCalledWith(500);
  });

  it('sends the login phone OTP when phone OTP login is enabled', async () => {
    const { sendLoginPhoneOTP } = await loadOtpController();
    const res = buildRes();

    await sendLoginPhoneOTP(
      buildReq(buildUser(), {
        headers: {
          'x-seamless-auth-delivery-mode': 'external',
          'x-seamless-service-token': await mintInternalServiceToken(),
        },
      }),
      res,
    );

    expect(generatePhoneOTPMock).toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(200);
  });

  it('answers a login phone OTP for an unverified phone as for no phone', async () => {
    const { sendLoginPhoneOTP } = await loadOtpController();
    const res = buildRes();

    await sendLoginPhoneOTP(buildReq(buildUser({ phoneVerified: false })), res);

    expect(generatePhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(400);
    expect(res.json).toHaveBeenCalledWith({ error: 'Invalid data' });
  });

  it('refuses login phone verification for an unverified phone', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const res = buildRes();

    await verifyLoginPhoneNumber(
      buildReq(buildUser({ phoneVerified: false }), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
    expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('sends the registration phone OTP for an account not yet claimed', async () => {
    const { sendRegistrationPhoneOTP } = await loadOtpController();
    const res = buildRes();

    await sendRegistrationPhoneOTP(buildReq(unclaimedUser()), res);

    expect(generatePhoneOTPMock).toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(200);
  });

  it('sends no registration phone OTP to a verified account', async () => {
    const { sendRegistrationPhoneOTP } = await loadOtpController();
    const res = buildRes();

    await sendRegistrationPhoneOTP(buildReq(buildUser({ phoneVerified: false })), res);

    expect(generatePhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json).toHaveBeenCalledWith({ message: 'success', token: 'ephemeral-token' });
  });

  it('refuses registration phone verification on a verified account', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();

    await verifyPhoneNumber(
      buildReq(buildUser({ phoneVerified: false }), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('sends the login email OTP when email OTP login is enabled', async () => {
    const { sendLoginEmailOTP } = await loadOtpController();
    const res = buildRes();

    await sendLoginEmailOTP(
      buildReq(buildUser(), {
        headers: {
          'x-seamless-auth-delivery-mode': 'external',
          'x-seamless-service-token': await mintInternalServiceToken(),
        },
      }),
      res,
    );

    expect(generateEmailOTPMock).toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(200);
  });

  it('logs a null userId when a disabled login method has no authenticated user', async () => {
    const { sendLoginEmailOTP } = await loadOtpController();
    const res = buildRes();
    getSystemConfigMock.mockResolvedValue({
      login_methods: ['passkey'],
      passkey_login_fallback_enabled: true,
    });

    const req = { body: {}, headers: {}, get: vi.fn() } as any;
    await sendLoginEmailOTP(req, res);

    expect(res.status).toHaveBeenCalledWith(403);
    expect(authEventLogMock).toHaveBeenCalledWith(
      expect.objectContaining({ userId: null, type: 'login_failed' }),
    );
  });

  it('returns 401 when the phone verification token is missing', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();

    await verifyPhoneNumber(buildReq(unclaimedUser(), { body: {} }), res);

    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns 401 when the phone is missing during verification', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();

    await verifyPhoneNumber(
      buildReq(unclaimedUser({ phone: null }), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns 200 when phone verification completes the user', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();
    const verifiedUser = buildUser({ phoneVerified: true, emailVerified: true, verified: true });
    verifyPhoneOTPMock.mockResolvedValue({ user: verifiedUser, verified: true });

    await verifyPhoneNumber(
      buildReq(unclaimedUser(), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(200);
    expect(res.json).toHaveBeenCalledWith({ message: 'Success' });
  });

  it('checks each code against the attempt that asked for it', async () => {
    const otp = await loadOtpController();
    const user = unclaimedUser();
    const req = buildReq(user, { attemptId: 'attempt-a', body: { verificationToken: '123456' } });
    verifyPhoneOTPMock.mockResolvedValue({ user, verified: false });
    verifyEmailOTPMock.mockResolvedValue({ user, verified: false });

    await otp.verifyPhoneNumber(req, buildRes());
    await otp.verifyEmail(req, buildRes());

    // The registration phone route must not succeed against a claim that landed first.
    expect(verifyPhoneOTPMock).toHaveBeenCalledWith(user, '123456', req, {
      attemptId: 'attempt-a',
      unverifiedOnly: true,
    });
    expect(verifyEmailOTPMock).toHaveBeenCalledWith(user, '123456', req, {
      attemptId: 'attempt-a',
    });
  });

  it('checks login codes against the attempt that asked for them', async () => {
    const otp = await loadOtpController();
    const user = buildUser();
    const req = buildReq(user, { attemptId: 'attempt-a', body: { verificationToken: '123456' } });
    verifyPhoneOTPMock.mockResolvedValue({ user, verified: false });
    verifyEmailOTPMock.mockResolvedValue({ user, verified: false });

    await otp.verifyLoginPhoneNumber(req, buildRes());
    await otp.verifyLoginEmail(req, buildRes());

    expect(hasPendingOtpMock).toHaveBeenCalledWith(user, 'phone', req);
    expect(hasPendingOtpMock).toHaveBeenCalledWith(user, 'email', req);
    expect(verifyPhoneOTPMock).toHaveBeenCalledWith(user, '123456', req);
    expect(verifyEmailOTPMock).toHaveBeenCalledWith(user, '123456', req);
  });

  it('returns 401 when phone verification does not match', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();
    verifyPhoneOTPMock.mockResolvedValue({ user: buildUser(), verified: false });

    await verifyPhoneNumber(
      buildReq(unclaimedUser(), { body: { verificationToken: 'wrong' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('answers 409 when another account has already verified the number', async () => {
    const { UniqueConstraintError } = await import('sequelize');
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();
    verifyPhoneOTPMock.mockRejectedValue(
      new Error('Failed to update user verification via phone OTP', {
        cause: new UniqueConstraintError({}),
      }),
    );

    await verifyPhoneNumber(
      buildReq(unclaimedUser(), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(409);
    expect(res.json).toHaveBeenCalledWith(
      expect.objectContaining({ error: 'Phone number in use' }),
    );
  });

  it('returns 500 when phone verification throws', async () => {
    const { verifyPhoneNumber } = await loadOtpController();
    const res = buildRes();
    verifyPhoneOTPMock.mockRejectedValue(new Error('db down'));

    await verifyPhoneNumber(
      buildReq(unclaimedUser(), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: 'Internal server error' });
  });

  it('returns 401 when no email code is waiting on this attempt', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();
    const user = buildUser();
    const req = buildReq(user, { body: { verificationToken: 'EMAILOTP' } });
    hasPendingOtpMock.mockResolvedValue(false);

    await verifyEmail(req, res);

    expect(hasPendingOtpMock).toHaveBeenCalledWith(user, 'email', req);
    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns 401 when the email verification token is absent from the body', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();

    await verifyEmail(buildReq(buildUser(), { body: {} }), res);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns 401 when the email is missing during verification', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();

    await verifyEmail(
      buildReq(buildUser({ email: null as unknown as string }), {
        body: { verificationToken: 'EMAILOTP' },
      }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns success without a session when email verification is partial', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();
    const partialUser = buildUser({ emailVerified: true, verified: false });
    verifyEmailOTPMock.mockResolvedValue({ user: partialUser, verified: true });

    await verifyEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

    expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
    expect(res.json).toHaveBeenCalledWith({ message: 'Success' });
  });

  it('defaults roles to an empty array on full email verification', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();
    const verifiedUser = buildUser({ roles: undefined });
    verifyEmailOTPMock.mockResolvedValue({ user: verifiedUser, verified: true });

    await verifyEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

    expect(issueSessionAndRespondMock).toHaveBeenCalledWith(
      expect.objectContaining({ user: expect.objectContaining({ roles: [] }) }),
    );
  });

  it('returns 401 when email verification does not match', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();
    verifyEmailOTPMock.mockResolvedValue({ user: buildUser(), verified: false });

    await verifyEmail(buildReq(buildUser(), { body: { verificationToken: 'wrong' } }), res);

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('stops login phone verification when the user is locked out', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const res = buildRes();
    rejectIfUserLockedMock.mockResolvedValue(true);

    await verifyLoginPhoneNumber(
      buildReq(buildUser(), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
  });

  it('returns 401 when no login phone code is waiting on this attempt', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const res = buildRes();
    const user = buildUser();
    const req = buildReq(user, { body: { verificationToken: '123456' } });
    hasPendingOtpMock.mockResolvedValue(false);

    await verifyLoginPhoneNumber(req, res);

    expect(hasPendingOtpMock).toHaveBeenCalledWith(user, 'phone', req);
    expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns 401 when the login phone or email is missing', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const res = buildRes();

    await verifyLoginPhoneNumber(
      buildReq(buildUser({ phone: null }), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('returns success without a session when login phone verification is partial', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const res = buildRes();
    const partialUser = buildUser({ phoneVerified: true, emailVerified: false, verified: false });
    verifyPhoneOTPMock.mockResolvedValue({ user: partialUser, verified: true });

    await verifyLoginPhoneNumber(
      buildReq(buildUser(), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
    expect(res.json).toHaveBeenCalledWith({ message: 'Success' });
  });

  it('returns 500 when login phone verification throws', async () => {
    const { verifyLoginPhoneNumber } = await loadOtpController();
    const res = buildRes();
    verifyPhoneOTPMock.mockRejectedValue(new Error('db down'));

    await verifyLoginPhoneNumber(
      buildReq(buildUser(), { body: { verificationToken: '123456' } }),
      res,
    );

    expect(res.status).toHaveBeenCalledWith(500);
    expect(res.json).toHaveBeenCalledWith({ error: 'Internal server error' });
  });

  it('stops email verification when the user is locked out', async () => {
    const { verifyEmail } = await loadOtpController();
    const res = buildRes();
    rejectIfUserLockedMock.mockResolvedValue(true);

    await verifyEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

    expect(hasPendingOtpMock).not.toHaveBeenCalled();
    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
  });

  it('stops login email verification when the user is locked out', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const res = buildRes();
    rejectIfUserLockedMock.mockResolvedValue(true);

    await verifyLoginEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
  });

  it('returns 401 when no login email code is waiting on this attempt', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const res = buildRes();
    const user = buildUser();
    const req = buildReq(user, { body: { verificationToken: 'EMAILOTP' } });
    hasPendingOtpMock.mockResolvedValue(false);

    await verifyLoginEmail(req, res);

    expect(hasPendingOtpMock).toHaveBeenCalledWith(user, 'email', req);
    expect(verifyEmailOTPMock).not.toHaveBeenCalled();
    expect(res.status).toHaveBeenCalledWith(401);
    expect(res.json).toHaveBeenCalledWith({ error: 'Not allowed' });
  });

  it('defaults roles to an empty array on full login email verification', async () => {
    const { verifyLoginEmail } = await loadOtpController();
    const res = buildRes();
    const verifiedUser = buildUser({ roles: undefined });
    verifyEmailOTPMock.mockResolvedValue({ user: verifiedUser, verified: true });

    await verifyLoginEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

    expect(issueSessionAndRespondMock).toHaveBeenCalledWith(
      expect.objectContaining({ user: expect.objectContaining({ roles: [] }) }),
    );
  });

  describe('attempt and delivery telemetry', () => {
    it('re-mints the ephemeral token with the attempt it arrived on', async () => {
      const { sendEmailOTP } = await loadOtpController();
      const user = buildUser();
      const req = buildReq(user, { attemptId: 'attempt-1' });
      const res = buildRes();

      await sendEmailOTP(req, res);

      expect(reissueEphemeralTokenMock).toHaveBeenCalledWith(
        user.id,
        expect.objectContaining({ attemptId: 'attempt-1' }),
      );
      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'otp_success', metadata: { channel: 'email' } }),
      );
    });

    it.each([['sendEmailOTP' as const], ['sendPhoneOTP' as const]])(
      '%s sends nothing when the attempt cannot be continued',
      async (name) => {
        const controller = await loadOtpController();
        const user = buildUser();
        const res = buildRes();

        reissueEphemeralTokenMock.mockRejectedValue(new Error('no attempt'));

        await controller[name](buildReq(user), res);

        expect(generateEmailOTPMock).not.toHaveBeenCalled();
        expect(generatePhoneOTPMock).not.toHaveBeenCalled();
        expect(res.status).toHaveBeenCalledWith(500);
      },
    );

    it('records the channel on a phone OTP send', async () => {
      const { sendPhoneOTP } = await loadOtpController();
      const user = buildUser();

      await sendPhoneOTP(buildReq(user), buildRes());

      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'otp_success', metadata: { channel: 'sms' } }),
      );
    });

    it('records a refused email send as otp_failed and still answers 500', async () => {
      const { sendEmailOTP } = await loadOtpController();
      // After the controller, so both sides of the instanceof see the same class.
      const { DeliveryError } = await import('../../../src/services/deliveryError.js');
      const user = buildUser();
      const res = buildRes();

      generateEmailOTPMock.mockRejectedValueOnce(
        new DeliveryError('Failed to send verification email', new Error('provider down')),
      );

      await sendEmailOTP(buildReq(user), res);

      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({
          userId: user.id,
          type: 'otp_failed',
          metadata: { reason: 'Delivery failed', channel: 'email' },
        }),
      );
      expect(res.status).toHaveBeenCalledWith(500);
    });

    it('records a refused SMS send as otp_failed', async () => {
      const { sendPhoneOTP } = await loadOtpController();
      const { DeliveryError } = await import('../../../src/services/deliveryError.js');
      const user = buildUser();
      const res = buildRes();

      generatePhoneOTPMock.mockRejectedValueOnce(
        new DeliveryError('Failed to send verification SMS', new Error('sms down')),
      );

      await sendPhoneOTP(buildReq(user), res);

      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'otp_failed',
          metadata: { reason: 'Delivery failed', channel: 'sms' },
        }),
      );
      expect(res.status).toHaveBeenCalledWith(500);
    });

    // The row that saves the code failing is a server fault, not a delivery failure.
    it('does not record otp_failed when the failure was not delivery', async () => {
      const { sendEmailOTP } = await loadOtpController();
      const user = buildUser();
      const res = buildRes();

      generateEmailOTPMock.mockRejectedValueOnce(new Error('Failed to set user OTP'));

      await sendEmailOTP(buildReq(user), res);

      expect(authEventLogMock).not.toHaveBeenCalledWith(
        expect.objectContaining({ type: 'otp_failed' }),
      );
      expect(res.status).toHaveBeenCalledWith(500);
    });
  });

  describe('when a passkey is required', () => {
    async function loadWithPasskeyHolder(credentialCount = 1) {
      const controller = await loadOtpController();
      const { Credential } = await import('../../../src/models/credentials.js');
      (Credential.count as any).mockResolvedValue(credentialCount);
      return controller;
    }

    const fallbackOff = {
      login_methods: ['passkey', 'magic_link', 'email_otp', 'phone_otp'],
      passkey_login_fallback_enabled: false,
    };

    // The bypass this closes: `/login` offered such an account only a passkey, but the
    // OTP endpoints checked the deployment-wide method list alone and signed it in.
    it('refuses login email OTP to a passkey holder when fallback is off', async () => {
      const { sendLoginEmailOTP, verifyLoginEmail } = await loadWithPasskeyHolder();
      getSystemConfigMock.mockResolvedValue(fallbackOff);

      const sendRes = buildRes();
      await sendLoginEmailOTP(buildReq(buildUser()), sendRes);

      const verifyRes = buildRes();
      await verifyLoginEmail(
        buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }),
        verifyRes,
      );

      expect(generateEmailOTPMock).not.toHaveBeenCalled();
      expect(verifyEmailOTPMock).not.toHaveBeenCalled();
      expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
      expect(sendRes.status).toHaveBeenCalledWith(403);
      expect(verifyRes.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
    });

    it('refuses login phone OTP to a passkey holder when fallback is off', async () => {
      const { verifyLoginPhoneNumber } = await loadWithPasskeyHolder();
      getSystemConfigMock.mockResolvedValue(fallbackOff);
      const res = buildRes();

      await verifyLoginPhoneNumber(
        buildReq(buildUser(), { body: { verificationToken: '123456' } }),
        res,
      );

      expect(verifyPhoneOTPMock).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
    });

    it('still lets an account without a passkey use the fallback', async () => {
      const { sendLoginEmailOTP } = await loadWithPasskeyHolder(0);
      getSystemConfigMock.mockResolvedValue(fallbackOff);
      const res = buildRes();

      await sendLoginEmailOTP(buildReq(buildUser()), res);

      expect(generateEmailOTPMock).toHaveBeenCalled();
      expect(res.status).not.toHaveBeenCalledWith(403);
    });

    it('refuses to sign an already verified passkey holder in through email verification', async () => {
      const { verifyEmail } = await loadWithPasskeyHolder();
      getSystemConfigMock.mockResolvedValue(fallbackOff);
      const res = buildRes();

      await verifyEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

      expect(verifyEmailOTPMock).not.toHaveBeenCalled();
      expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
    });

    it('refuses every code sign-in in phishing-resistant-only mode', async () => {
      const { sendLoginEmailOTP, verifyEmail } = await loadWithPasskeyHolder(0);
      getSystemConfigMock.mockResolvedValue({
        login_methods: ['passkey', 'email_otp'],
        passkey_login_fallback_enabled: true,
        phishing_resistant_only: true,
      });

      const sendRes = buildRes();
      await sendLoginEmailOTP(buildReq(buildUser()), sendRes);
      const verifyRes = buildRes();
      await verifyEmail(
        buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }),
        verifyRes,
      );

      expect(sendRes.status).toHaveBeenCalledWith(403);
      expect(verifyRes.status).toHaveBeenCalledWith(403);
      expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
    });

    it('still verifies a new account in phishing-resistant-only mode, once', async () => {
      const { verifyEmail } = await loadWithPasskeyHolder(0);
      getSystemConfigMock.mockResolvedValue({
        login_methods: ['passkey'],
        passkey_login_fallback_enabled: false,
        phishing_resistant_only: true,
      });
      const newcomer = buildUser({ verified: false, emailVerified: false });
      verifyEmailOTPMock.mockResolvedValue({
        user: buildUser({ verified: true, emailVerified: true }),
        verified: true,
      });

      await verifyEmail(
        buildReq(newcomer, { body: { verificationToken: 'EMAILOTP' } }),
        buildRes(),
      );

      expect(issueSessionAndRespondMock).toHaveBeenCalledWith(
        expect.objectContaining({ method: 'email_otp', accountVerification: true }),
      );
    });
  });

  describe('when email OTP is not a login method', () => {
    const emailOtpOff = {
      login_methods: ['passkey', 'magic_link'],
      passkey_login_fallback_enabled: true,
    };

    // The bypass this closes: the registration path signed a verified account in with an
    // email code whatever login_methods said.
    it('refuses to send a registration code to an already verified account', async () => {
      const { sendRegistrationEmailOTP } = await loadOtpController();
      getSystemConfigMock.mockResolvedValue(emailOtpOff);
      const res = buildRes();

      await sendRegistrationEmailOTP(buildReq(buildUser()), res);

      expect(generateEmailOTPMock).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
    });

    it('refuses to sign an already verified account in through email verification', async () => {
      const { verifyEmail } = await loadOtpController();
      getSystemConfigMock.mockResolvedValue(emailOtpOff);
      const res = buildRes();

      await verifyEmail(buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }), res);

      expect(verifyEmailOTPMock).not.toHaveBeenCalled();
      expect(issueSessionAndRespondMock).not.toHaveBeenCalled();
      expect(res.status).toHaveBeenCalledWith(403);
      expect(res.json).toHaveBeenCalledWith({ error: 'login_method_disabled' });
      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'login_failed',
          metadata: { reason: 'Login method disabled', method: 'email_otp' },
        }),
      );
    });

    it('still sends a code to and verifies an unverified account', async () => {
      const { sendRegistrationEmailOTP, verifyEmail } = await loadOtpController();
      getSystemConfigMock.mockResolvedValue(emailOtpOff);
      const newcomer = () => buildUser({ verified: false, emailVerified: false });
      verifyEmailOTPMock.mockResolvedValue({ user: buildUser(), verified: true });

      const sendRes = buildRes();
      await sendRegistrationEmailOTP(buildReq(newcomer()), sendRes);
      await verifyEmail(
        buildReq(newcomer(), { body: { verificationToken: 'EMAILOTP' } }),
        buildRes(),
      );

      expect(generateEmailOTPMock).toHaveBeenCalled();
      expect(sendRes.status).toHaveBeenCalledWith(200);
      expect(issueSessionAndRespondMock).toHaveBeenCalledWith(
        expect.objectContaining({ method: 'email_otp', accountVerification: true }),
      );
    });
  });

  it('signs a verified account in as a login rather than an account verification', async () => {
    const { sendRegistrationEmailOTP, verifyEmail } = await loadOtpController();
    verifyEmailOTPMock.mockResolvedValue({ user: buildUser(), verified: true });

    const sendRes = buildRes();
    await sendRegistrationEmailOTP(buildReq(buildUser()), sendRes);
    await verifyEmail(
      buildReq(buildUser(), { body: { verificationToken: 'EMAILOTP' } }),
      buildRes(),
    );

    expect(sendRes.status).toHaveBeenCalledWith(200);
    expect(issueSessionAndRespondMock).toHaveBeenCalledWith(
      expect.objectContaining({ method: 'email_otp', accountVerification: false }),
    );
  });

  describe('review accounts', () => {
    const flagged = (metadata: Record<string, unknown>) =>
      expect.objectContaining({ metadata: { ...metadata, reviewAccount: true } });

    beforeEach(() => {
      vi.stubEnv('REVIEW_ACCOUNT_EMAILS', 'test@example.com');
      vi.stubEnv('REVIEW_ACCOUNT_CODE', 'REVUEW');
    });

    it('flags the code sent to a review address', async () => {
      const { sendEmailOTP } = await loadOtpController();

      await sendEmailOTP(buildReq(buildUser()), buildRes());

      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'otp_success',
          metadata: { channel: 'email', reviewAccount: true },
        }),
      );
    });

    it('flags a refused send to a review address', async () => {
      const { sendEmailOTP } = await loadOtpController();
      const { DeliveryError } = await import('../../../src/services/deliveryError.js');

      generateEmailOTPMock.mockRejectedValueOnce(
        new DeliveryError('Failed to send verification email', new Error('provider down')),
      );

      await sendEmailOTP(buildReq(buildUser()), buildRes());

      expect(authEventLogMock).toHaveBeenCalledWith(
        flagged({ reason: 'Delivery failed', channel: 'email' }),
      );
    });

    it('flags both success events of a review address login', async () => {
      const { verifyLoginEmail } = await loadOtpController();
      verifyEmailOTPMock.mockResolvedValue({ user: buildUser(), verified: true });

      await verifyLoginEmail(
        buildReq(buildUser(), { body: { verificationToken: 'REVUEW' } }),
        buildRes(),
      );

      expect(authEventLogMock).toHaveBeenCalledWith(flagged({ channel: 'email' }));
      expect(authEventLogMock).toHaveBeenCalledWith(
        flagged({ reason: 'User completed email verification', channel: 'email' }),
      );
    });

    it('flags a failed login code for a review address', async () => {
      const { verifyLoginEmail } = await loadOtpController();
      verifyEmailOTPMock.mockResolvedValue({ user: buildUser(), verified: false });

      await verifyLoginEmail(
        buildReq(buildUser(), { body: { verificationToken: 'WRONGG' } }),
        buildRes(),
      );

      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({
          type: 'verify_otp_failed',
          metadata: { reason: 'User verification failed for email', reviewAccount: true },
        }),
      );
    });

    it('flags verification of a review address, success and failure', async () => {
      const { verifyEmail } = await loadOtpController();
      verifyEmailOTPMock.mockResolvedValueOnce({ user: buildUser(), verified: true });

      await verifyEmail(
        buildReq(buildUser({ verified: false }), { body: { verificationToken: 'REVUEW' } }),
        buildRes(),
      );

      expect(authEventLogMock).toHaveBeenCalledWith(
        flagged({ reason: 'User verified their email', channel: 'email' }),
      );
      expect(authEventLogMock).toHaveBeenCalledWith(
        flagged({ reason: 'User completed email verification', channel: 'email' }),
      );

      verifyEmailOTPMock.mockResolvedValueOnce({ user: buildUser(), verified: false });

      await verifyEmail(
        buildReq(buildUser({ verified: false }), { body: { verificationToken: 'WRONGG' } }),
        buildRes(),
      );

      expect(authEventLogMock).toHaveBeenCalledWith(
        flagged({ reason: 'User verification failed for email' }),
      );
    });

    it('does not flag any other address', async () => {
      const { sendEmailOTP, verifyLoginEmail } = await loadOtpController();
      const other = buildUser({ email: 'someone@example.com' });
      verifyEmailOTPMock.mockResolvedValue({ user: other, verified: true });

      await sendEmailOTP(buildReq(other), buildRes());
      await verifyLoginEmail(
        buildReq(other, { body: { verificationToken: 'ABCDEF' } }),
        buildRes(),
      );

      for (const [options] of authEventLogMock.mock.calls) {
        expect(options.metadata).not.toHaveProperty('reviewAccount');
      }
    });

    it('does not flag a phone code for a review account', async () => {
      const { sendPhoneOTP } = await loadOtpController();

      await sendPhoneOTP(buildReq(buildUser()), buildRes());

      expect(authEventLogMock).toHaveBeenCalledWith(
        expect.objectContaining({ type: 'otp_success', metadata: { channel: 'sms' } }),
      );
    });
  });
});
