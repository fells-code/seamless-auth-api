/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

/**
 * Who a code belongs to: the sign-in or registration attempt an ephemeral token carries,
 * or the access session that asked for it. A code is only checked against the codes its
 * own attempt was sent, so a send from another attempt neither replaces it nor can be
 * used in its place.
 */
export interface OtpScope {
  attemptId?: string;
  sessionId?: string;
}

export function otpAttemptKey(scope: OtpScope): string {
  if (scope.attemptId) return `attempt:${scope.attemptId}`;
  if (scope.sessionId) return `session:${scope.sessionId}`;
  // Codes from callers with no scope would all share one slot, the thing this table removes.
  throw new Error('A one-time code needs an attempt or session scope');
}
