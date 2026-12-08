/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import type { AuthMessagingService, EmailTransport, SmsTransport } from '@seamless-auth/messaging';

import {
  createDirectAuthMessagingService,
  createDirectEmailTransport,
  createDirectSmsTransport,
  magicLinkAppSchemes,
} from '../config/directMessaging.js';
import { getSystemConfig } from '../config/getSystemConfig.js';
import getLogger from '../utils/logger.js';
import { normalizePhoneNumber } from '../utils/utils.js';
import { DeliveryError } from './deliveryError.js';

const logger = getLogger('messaging');

function shouldBypassDirectMessaging() {
  // Not `=== 'development'`. Every other environment gate in the codebase asks whether
  // this is production, and testing for one name meant a staging, CI or unset NODE_ENV
  // tried to reach a real provider and failed the request that triggered it.
  const isProduction = process.env.NODE_ENV === 'production';
  const enableInDev = process.env.MESSAGING_ENABLE_IN_DEV === 'true';

  return !isProduction && !enableInDev;
}

// Built once and reused. Each construction builds a provider client per channel, so
// doing it per message threw away connection reuse and re-read configuration on every
// OTP. Keyed on app_name and the magic link app schemes, its only inputs, so a config
// change still takes effect on the next send.
let cachedService: { key: string; service: AuthMessagingService } | null = null;

async function getMessagingService() {
  const { app_name, magic_link_redirect_uris } = await getSystemConfig();
  const appLinkSchemes = magicLinkAppSchemes(magic_link_redirect_uris ?? []);
  const key = JSON.stringify([app_name, appLinkSchemes]);

  if (cachedService?.key === key) {
    return cachedService.service;
  }

  const service = createDirectAuthMessagingService(app_name, appLinkSchemes);
  cachedService = { key, service };

  return service;
}

export const sendOTPEmail = async (to: string, token: string) => {
  logger.debug('Sending verification email');

  if (shouldBypassDirectMessaging()) {
    logger.debug('Skipping direct email delivery in development');
    return;
  }

  try {
    const messaging = await getMessagingService();

    await messaging.sendOtpEmail({
      to,
      token,
    });

    logger.info('Verification email sent');
  } catch (error) {
    logger.error(`Failed to send verification email ${error}`);
    throw new DeliveryError('Failed to send verification email', error);
  }
};

export const sendOTPSMS = async (to: string, token: number) => {
  logger.debug('Sending verification SMS');

  if (shouldBypassDirectMessaging()) {
    logger.debug('Skipping direct SMS delivery in development');
    return;
  }

  try {
    const messaging = await getMessagingService();
    const normalizedPhone = normalizePhoneNumber(to);

    if (!normalizedPhone) {
      throw new Error('Invalid phone number for direct SMS delivery');
    }

    await messaging.sendOtpSms({
      to: normalizedPhone,
      token,
    });
  } catch (error) {
    logger.error(`Failed to send verification SMS ${error}`);
    throw new DeliveryError('Failed to send verification SMS', error);
  }
};

export const sendMagicLinkEmail = async (to: string, token: string, safeRedirect: string) => {
  logger.debug('Sending magic link');

  if (shouldBypassDirectMessaging()) {
    logger.debug('Skipping direct magic link delivery in development');
    return;
  }

  try {
    const messaging = await getMessagingService();

    await messaging.sendMagicLinkEmail({
      to,
      token,
      magicLinkUrl: safeRedirect,
    });
  } catch (error) {
    logger.error(`Failed to send magic link email ${error}`);
    throw new DeliveryError('Failed to send magic link email', error);
  }
};

export const sendEnrollmentInviteEmail = async (to: string, signInUrl: string) => {
  logger.debug('Sending enrollment invite');

  if (shouldBypassDirectMessaging()) {
    logger.debug('Skipping direct enrollment invite delivery in development');
    return;
  }

  try {
    const messaging = await getMessagingService();

    await messaging.sendEnrollmentInviteEmail({ to, signInUrl });
  } catch (error) {
    logger.error(`Failed to send enrollment invite email ${error}`);
    throw new DeliveryError('Failed to send enrollment invite email', error);
  }
};

// The messaging contract has templates only for sign-in messages, so account notices go
// straight to the configured transport with text written here.
let noticeEmailTransport: EmailTransport | null = null;
let noticeSmsTransport: SmsTransport | null = null;

/**
 * Whether the API can send an account notice on a channel itself. Outside production a
 * send is skipped and reported as sent, so this answers true there too; otherwise the
 * channel's transport has to be configured.
 */
export function canSendNoticeDirectly(channel: 'email' | 'phone') {
  if (shouldBypassDirectMessaging()) {
    return true;
  }

  try {
    if (channel === 'email') {
      noticeEmailTransport ??= createDirectEmailTransport();
    } else {
      noticeSmsTransport ??= createDirectSmsTransport();
    }
    return true;
  } catch (error) {
    logger.debug(`No direct transport for account notices on ${channel}: ${error}`);
    return false;
  }
}

export const sendNoticeEmail = async (to: string, subject: string, text: string) => {
  logger.debug('Sending account notice email');

  if (shouldBypassDirectMessaging()) {
    logger.debug('Skipping direct notice email delivery in development');
    return;
  }

  try {
    noticeEmailTransport ??= createDirectEmailTransport();
    await noticeEmailTransport.send({ to, subject, text });
  } catch (error) {
    logger.error(`Failed to send account notice email ${error}`);
    throw new DeliveryError('Failed to send account notice email', error);
  }
};

export const sendNoticeSms = async (to: string, body: string) => {
  logger.debug('Sending account notice SMS');

  if (shouldBypassDirectMessaging()) {
    logger.debug('Skipping direct notice SMS delivery in development');
    return;
  }

  try {
    const normalizedPhone = normalizePhoneNumber(to);

    if (!normalizedPhone) {
      throw new Error('Invalid phone number for direct SMS delivery');
    }

    noticeSmsTransport ??= createDirectSmsTransport();
    await noticeSmsTransport.send({ to: normalizedPhone, body });
  } catch (error) {
    logger.error(`Failed to send account notice SMS ${error}`);
    throw new DeliveryError('Failed to send account notice SMS', error);
  }
};
