/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { QueryTypes } from 'sequelize';

import { getSequelize } from '../models/index.js';
import {
  type AuthEventType,
  SIGN_IN_FAILURE_TYPES,
  SIGN_IN_SUCCESS_TYPES,
} from '../schemas/authEvent.types.js';

export interface LifetimeMetrics {
  /** The earliest row any total covers, or null before anything has been counted. */
  countedSince: string | null;
  usersCreated: number;
  loginSuccess: number;
  loginFailed: number;
  successRate: number;
  otpUsage: number;
  passkeyUsage: number;
  /** Every audit event ever recorded, of any type. */
  events: number;
}

const USERS_CREATED = 'users_created';
const eventCounter = (type: AuthEventType) => `event:${type}`;

/**
 * Lifetime figures from `lifetime_totals`, which insert triggers keep, so audit retention
 * and deleted users do not lower them. The sign-in figures use the same event types as
 * the ranged dashboard metrics.
 */
export async function getLifetimeMetrics(): Promise<LifetimeMetrics> {
  const rows = await getSequelize().query<{ counter: string; total: string; since: Date }>(
    'SELECT counter, total, since FROM lifetime_totals',
    { type: QueryTypes.SELECT },
  );

  const totals = new Map(rows.map((row) => [row.counter, Number(row.total)]));
  const sum = (counters: readonly string[]) =>
    counters.reduce((total, counter) => total + (totals.get(counter) ?? 0), 0);

  const loginSuccess = sum(SIGN_IN_SUCCESS_TYPES.map(eventCounter));
  const loginFailed = sum(SIGN_IN_FAILURE_TYPES.map(eventCounter));
  const attempts = loginSuccess + loginFailed;

  const earliest = rows.reduce<Date | null>(
    (min, row) => (min === null || row.since < min ? row.since : min),
    null,
  );

  return {
    countedSince: earliest ? new Date(earliest).toISOString() : null,
    usersCreated: totals.get(USERS_CREATED) ?? 0,
    loginSuccess,
    loginFailed,
    successRate: attempts > 0 ? loginSuccess / attempts : 0,
    otpUsage: totals.get(eventCounter('otp_success')) ?? 0,
    passkeyUsage: totals.get(eventCounter('webauthn_login_success')) ?? 0,
    events: sum(rows.map((row) => row.counter).filter((counter) => counter.startsWith('event:'))),
  };
}
