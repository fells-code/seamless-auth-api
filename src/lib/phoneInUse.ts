/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { UniqueConstraintError } from 'sequelize';

/**
 * Whether verifying a phone failed because another account had already verified the same
 * number. Only verified numbers are unique, so this is the one point where it can show, and
 * only to someone who has just proven they hold the phone.
 */
export function isPhoneInUseError(error: unknown): boolean {
  let current: unknown = error;

  for (let depth = 0; current instanceof Error && depth < 5; depth++) {
    if (current instanceof UniqueConstraintError) return true;
    current = current.cause;
  }

  return false;
}

export const PHONE_IN_USE_BODY = {
  error: 'Phone number in use',
  message: 'This phone number is already verified on another account.',
} as const;
