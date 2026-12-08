import { vi } from 'vitest';

const sendOtpEmailMock = vi.fn();
const sendOtpSmsMock = vi.fn();
const sendMagicLinkEmailMock = vi.fn();
const sendEnrollmentInviteEmailMock = vi.fn();
const createDirectAuthMessagingServiceMock = vi.fn(() => ({
  sendOtpEmail: sendOtpEmailMock,
  sendOtpSms: sendOtpSmsMock,
  sendMagicLinkEmail: sendMagicLinkEmailMock,
  sendEnrollmentInviteEmail: sendEnrollmentInviteEmailMock,
}));

const emailTransportSendMock = vi.fn();
const smsTransportSendMock = vi.fn();
const createDirectEmailTransportMock = vi.fn(() => ({
  name: 'email',
  send: emailTransportSendMock,
}));
const createDirectSmsTransportMock = vi.fn(() => ({ name: 'sms', send: smsTransportSendMock }));

vi.unmock('../../../src/services/messagingService');
const magicLinkAppSchemesMock = vi.fn((_uris: string[]) => [] as string[]);

vi.mock('../../../src/config/directMessaging', () => ({
  createDirectAuthMessagingService: createDirectAuthMessagingServiceMock,
  magicLinkAppSchemes: magicLinkAppSchemesMock,
  createDirectEmailTransport: createDirectEmailTransportMock,
  createDirectSmsTransport: createDirectSmsTransportMock,
}));
vi.mock('../../../src/config/getSystemConfig', () => ({
  getSystemConfig: vi.fn(async () => ({
    app_name: 'Seamless Auth Test',
  })),
}));
vi.mock('../../../src/utils/logger', () => ({
  default: () => ({
    debug: vi.fn(),
    info: vi.fn(),
    error: vi.fn(),
  }),
}));

import { describe, it, expect, beforeEach } from 'vitest';

describe('messagingService', () => {
  beforeEach(() => {
    vi.resetModules();
    vi.clearAllMocks();
    process.env.MESSAGING_ENABLE_IN_DEV = '';
  });

  it('does nothing in development (email)', async () => {
    process.env.NODE_ENV = 'development';

    const { sendOTPEmail } = await import('../../../src/services/messagingService');

    await expect(sendOTPEmail('test@example.com', '123456')).resolves.toBeUndefined();
    expect(createDirectAuthMessagingServiceMock).not.toHaveBeenCalled();
  });

  it('does nothing in development (sms)', async () => {
    process.env.NODE_ENV = 'development';

    const { sendOTPSMS } = await import('../../../src/services/messagingService');

    await expect(sendOTPSMS('+123', 123456)).resolves.toBeUndefined();
    expect(createDirectAuthMessagingServiceMock).not.toHaveBeenCalled();
  });

  it('does nothing in development (magic link)', async () => {
    process.env.NODE_ENV = 'development';

    const { sendMagicLinkEmail } = await import('../../../src/services/messagingService');

    await expect(
      sendMagicLinkEmail('test@example.com', 'token', 'http://safe'),
    ).resolves.toBeUndefined();
    expect(createDirectAuthMessagingServiceMock).not.toHaveBeenCalled();
  });

  it('can execute direct delivery in development when enabled', async () => {
    process.env.NODE_ENV = 'development';
    process.env.MESSAGING_ENABLE_IN_DEV = 'true';

    const { sendOTPEmail } = await import('../../../src/services/messagingService');

    await expect(sendOTPEmail('test@example.com', '123456')).resolves.toBeUndefined();

    expect(createDirectAuthMessagingServiceMock).toHaveBeenCalledWith('Seamless Auth Test', []);
    expect(sendOtpEmailMock).toHaveBeenCalledWith({
      to: 'test@example.com',
      token: '123456',
    });
  });

  it('does not throw in production', async () => {
    process.env.NODE_ENV = 'production';

    const { sendOTPEmail } = await import('../../../src/services/messagingService');

    await expect(sendOTPEmail('test@example.com', '123')).resolves.toBeUndefined();
    expect(createDirectAuthMessagingServiceMock).toHaveBeenCalledWith('Seamless Auth Test', []);
  });

  it('propagates production email delivery failures', async () => {
    process.env.NODE_ENV = 'production';
    sendOtpEmailMock.mockRejectedValueOnce(new Error('provider down'));

    const { sendOTPEmail } = await import('../../../src/services/messagingService');

    await expect(sendOTPEmail('test@example.com', '123')).rejects.toThrow('provider down');
  });

  it('propagates production SMS delivery failures', async () => {
    process.env.NODE_ENV = 'production';
    sendOtpSmsMock.mockRejectedValueOnce(new Error('sms down'));

    const { sendOTPSMS } = await import('../../../src/services/messagingService');

    await expect(sendOTPSMS('+14155552671', 123456)).rejects.toThrow('sms down');
  });

  it('propagates production magic-link delivery failures', async () => {
    process.env.NODE_ENV = 'production';
    sendMagicLinkEmailMock.mockRejectedValueOnce(new Error('email down'));

    const { sendMagicLinkEmail } = await import('../../../src/services/messagingService');

    await expect(
      sendMagicLinkEmail('test@example.com', 'token', 'https://app.example.com/verify'),
    ).rejects.toThrow('email down');
  });

  it('does not send an enrollment invite in development', async () => {
    process.env.NODE_ENV = 'development';

    const { sendEnrollmentInviteEmail } = await import('../../../src/services/messagingService');

    await sendEnrollmentInviteEmail('test@example.com', 'https://app.example.com/login');
    expect(sendEnrollmentInviteEmailMock).not.toHaveBeenCalled();
  });

  it('sends an enrollment invite in production', async () => {
    process.env.NODE_ENV = 'production';

    const { sendEnrollmentInviteEmail } = await import('../../../src/services/messagingService');

    await sendEnrollmentInviteEmail('test@example.com', 'https://app.example.com/login');
    expect(sendEnrollmentInviteEmailMock).toHaveBeenCalledWith({
      to: 'test@example.com',
      signInUrl: 'https://app.example.com/login',
    });
  });

  it('reports a failed enrollment invite as a delivery error', async () => {
    process.env.NODE_ENV = 'production';
    sendEnrollmentInviteEmailMock.mockRejectedValueOnce(new Error('email down'));

    const { sendEnrollmentInviteEmail } = await import('../../../src/services/messagingService');
    const { DeliveryError } = await import('../../../src/services/deliveryError');

    await expect(
      sendEnrollmentInviteEmail('test@example.com', 'https://app.example.com/login'),
    ).rejects.toBeInstanceOf(DeliveryError);
  });

  it('rejects SMS delivery to an unparseable phone number', async () => {
    process.env.NODE_ENV = 'production';

    const { sendOTPSMS } = await import('../../../src/services/messagingService');

    await expect(sendOTPSMS('not-a-phone', 123456)).rejects.toThrow(
      'Invalid phone number for direct SMS delivery',
    );
    expect(sendOtpSmsMock).not.toHaveBeenCalled();
  });

  it('normalizes valid phone numbers before direct SMS delivery', async () => {
    process.env.NODE_ENV = 'production';

    const { sendOTPSMS } = await import('../../../src/services/messagingService');

    await expect(sendOTPSMS('+14155552671', 123456)).resolves.toBeUndefined();
    expect(sendOtpSmsMock).toHaveBeenCalledWith({ to: '+14155552671', token: 123456 });
  });

  it('does not send account notices in development', async () => {
    process.env.NODE_ENV = 'development';

    const { sendNoticeEmail, sendNoticeSms } =
      await import('../../../src/services/messagingService');

    await sendNoticeEmail('test@example.com', 'Subject', 'Body');
    await sendNoticeSms('+14155552671', 'Body');
    expect(createDirectEmailTransportMock).not.toHaveBeenCalled();
    expect(createDirectSmsTransportMock).not.toHaveBeenCalled();
  });

  it('sends account notices through the configured transports and reuses them', async () => {
    process.env.NODE_ENV = 'production';

    const { sendNoticeEmail, sendNoticeSms } =
      await import('../../../src/services/messagingService');

    await sendNoticeEmail('test@example.com', 'Subject', 'Body');
    await sendNoticeEmail('other@example.com', 'Subject', 'Body');
    await sendNoticeSms('+14155552671', 'Body');

    expect(emailTransportSendMock).toHaveBeenCalledWith({
      to: 'test@example.com',
      subject: 'Subject',
      text: 'Body',
    });
    expect(createDirectEmailTransportMock).toHaveBeenCalledTimes(1);
    expect(smsTransportSendMock).toHaveBeenCalledWith({ to: '+14155552671', body: 'Body' });
  });

  it('reports failed account notices as delivery errors', async () => {
    process.env.NODE_ENV = 'production';
    emailTransportSendMock.mockRejectedValueOnce(new Error('email down'));
    smsTransportSendMock.mockRejectedValueOnce(new Error('sms down'));

    const { sendNoticeEmail, sendNoticeSms } =
      await import('../../../src/services/messagingService');
    const { DeliveryError } = await import('../../../src/services/deliveryError');

    await expect(sendNoticeEmail('test@example.com', 'S', 'B')).rejects.toBeInstanceOf(
      DeliveryError,
    );
    await expect(sendNoticeSms('+14155552671', 'B')).rejects.toBeInstanceOf(DeliveryError);
    await expect(sendNoticeSms('not-a-phone', 'B')).rejects.toBeInstanceOf(DeliveryError);
  });

  it('can always send a notice outside production, where sends are skipped', async () => {
    process.env.NODE_ENV = 'development';

    const { canSendNoticeDirectly } = await import('../../../src/services/messagingService');

    expect(canSendNoticeDirectly('email')).toBe(true);
    expect(canSendNoticeDirectly('phone')).toBe(true);
    expect(createDirectSmsTransportMock).not.toHaveBeenCalled();
  });

  it('can send a notice in production only on a channel with a configured transport', async () => {
    process.env.NODE_ENV = 'production';
    createDirectSmsTransportMock.mockImplementationOnce(() => {
      throw new Error('MESSAGING_TWILIO_ACCOUNT_SID is required');
    });

    const { canSendNoticeDirectly } = await import('../../../src/services/messagingService');

    expect(canSendNoticeDirectly('email')).toBe(true);
    expect(canSendNoticeDirectly('phone')).toBe(false);
  });

  it('passes the magic link app schemes and rebuilds when they change', async () => {
    process.env.NODE_ENV = 'production';
    const { getSystemConfig } = await import('../../../src/config/getSystemConfig');
    const redirectUris = ['https://app.example.com/verify-magiclink', 'myapp://auth'];
    vi.mocked(getSystemConfig).mockResolvedValue({
      app_name: 'Seamless Auth Test',
      magic_link_redirect_uris: redirectUris,
    } as never);
    magicLinkAppSchemesMock.mockReturnValue(['myapp']);

    const { sendMagicLinkEmail } = await import('../../../src/services/messagingService');

    await sendMagicLinkEmail('test@example.com', 'token', 'myapp://auth?token=t#code=c');
    await sendMagicLinkEmail('test@example.com', 'token', 'myapp://auth?token=t#code=c');

    expect(magicLinkAppSchemesMock).toHaveBeenCalledWith(redirectUris);
    expect(createDirectAuthMessagingServiceMock).toHaveBeenCalledTimes(1);
    expect(createDirectAuthMessagingServiceMock).toHaveBeenCalledWith('Seamless Auth Test', [
      'myapp',
    ]);

    magicLinkAppSchemesMock.mockReturnValue(['myapp', 'otherapp']);
    await sendMagicLinkEmail('test@example.com', 'token', 'otherapp://auth?token=t#code=c');

    expect(createDirectAuthMessagingServiceMock).toHaveBeenCalledTimes(2);
    expect(createDirectAuthMessagingServiceMock).toHaveBeenLastCalledWith('Seamless Auth Test', [
      'myapp',
      'otherapp',
    ]);

    vi.mocked(getSystemConfig).mockReset();
    vi.mocked(getSystemConfig).mockResolvedValue({ app_name: 'Seamless Auth Test' } as never);
    magicLinkAppSchemesMock.mockReset();
    magicLinkAppSchemesMock.mockReturnValue([]);
  });
});
