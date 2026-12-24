/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { literal, Op, type Order, type WhereOptions } from 'sequelize';

import type { SessionAttributes } from '../models/sessions.js';
import type { UserAttributes } from '../models/users.js';
import type { AdminSessionListQuery, AdminUserListQuery } from '../schemas/admin.query.js';
import { escapeLike } from '../utils/escapeLike.js';

const HAS_ACTIVE_SESSION = `EXISTS (
  SELECT 1 FROM sessions s
  WHERE s."userId" = "User"."id"
    AND s."revokedAt" IS NULL
    AND s."replacedBySessionId" IS NULL
    AND s."expiresAt" > now()
    AND s."idleExpiresAt" > now()
)`;

const WINDOW_KEYS = new Set(['limit', 'offset', 'order']);

/**
 * The query parameters that shaped the result. An API without a filter drops it as an unknown
 * parameter and answers with every row, so a client needs this to tell the two apart.
 */
export function appliedFilters(query: AdminUserListQuery | AdminSessionListQuery) {
  return Object.entries(query)
    .filter(([key, value]) => value !== undefined && !WINDOW_KEYS.has(key))
    .map(([key]) => key);
}

// The id tie-break keeps rows with equal values from repeating or going missing across pages.
function orderBy(sort: string, order: 'asc' | 'desc'): Order {
  return [
    [sort, order === 'desc' ? 'DESC NULLS LAST' : 'ASC NULLS LAST'],
    ['id', 'ASC'],
  ];
}

export function userListWhere(query: AdminUserListQuery): WhereOptions<UserAttributes> {
  const conditions: WhereOptions<UserAttributes>[] = [];

  if (query.search) {
    const term = { [Op.iLike]: `%${escapeLike(query.search)}%` };
    conditions.push({ [Op.or]: [{ email: term }, { phone: term }] });
  }
  if (query.role) conditions.push({ roles: { [Op.contains]: [query.role] } });
  if (query.verified !== undefined) conditions.push({ verified: query.verified });
  if (query.activeSession !== undefined) {
    conditions.push(literal(`${query.activeSession ? '' : 'NOT '}${HAS_ACTIVE_SESSION}`));
  }
  if (query.signedInSince) {
    conditions.push({ lastLogin: { [Op.gte]: new Date(query.signedInSince) } });
  }
  if (query.notSignedInSince) {
    conditions.push({
      [Op.or]: [
        { lastLogin: { [Op.lt]: new Date(query.notSignedInSince) } },
        { lastLogin: { [Op.is]: literal('NULL') } },
      ],
    });
  }
  if (query.neverSignedIn !== undefined) {
    conditions.push({
      lastLogin: query.neverSignedIn ? { [Op.is]: literal('NULL') } : { [Op.not]: literal('NULL') },
    });
  }

  return conditions.length ? { [Op.and]: conditions } : {};
}

export function userListOrder(query: AdminUserListQuery) {
  return orderBy(query.sort ?? 'createdAt', query.order);
}

export function sessionListWhere(query: AdminSessionListQuery): WhereOptions<SessionAttributes> {
  const conditions: WhereOptions<SessionAttributes>[] = [];

  if (query.search) {
    const term = { [Op.iLike]: `%${escapeLike(query.search)}%` };
    conditions.push({ [Op.or]: [{ ipAddress: term }, { userAgent: term }, { deviceName: term }] });
  }
  if (query.usedSince) conditions.push({ lastUsedAt: { [Op.gte]: new Date(query.usedSince) } });
  if (query.notUsedSince) {
    conditions.push({ lastUsedAt: { [Op.lt]: new Date(query.notUsedSince) } });
  }
  if (query.expiresBefore) {
    conditions.push({ expiresAt: { [Op.lt]: new Date(query.expiresBefore) } });
  }

  return {
    revokedAt: null,
    replacedBySessionId: null,
    expiresAt: { [Op.gt]: new Date() },
    ...(conditions.length ? { [Op.and]: conditions } : {}),
  };
}

export function sessionListOrder(query: AdminSessionListQuery) {
  return query.sort ? orderBy(query.sort, query.order) : orderBy('lastUsedAt', 'desc');
}
