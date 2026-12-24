/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { PaginationQuerySchema } from '@seamless-auth/types';
import { z } from 'zod';

export { UserIdParamSchema } from '@seamless-auth/types';

// Accepts the parsed boolean as well as the query string, so the controller's second parse
// of an already validated query gives the same answer.
const BooleanQuerySchema = z.union([
  z.boolean(),
  z.enum(['true', 'false']).transform((value) => value === 'true'),
]);

const SearchQuerySchema = z.string().trim().min(1).max(120).optional();
const InstantQuerySchema = z.iso.datetime({ offset: true }).optional();
const SortOrderSchema = z.enum(['asc', 'desc']).optional().default('asc');

/**
 * Kept local for the same reason the organization list query is: only this server's own
 * list route needs the window and its filters. Filters combine with AND.
 */
export const AdminUserListQuerySchema = PaginationQuerySchema.extend({
  /** Matches email or phone. */
  search: SearchQuerySchema,
  /** Only users holding exactly this role. */
  role: z.string().trim().min(1).max(120).optional(),
  verified: BooleanQuerySchema.optional(),
  /** Whether the user holds a session that can still be used. */
  activeSession: BooleanQuerySchema.optional(),
  /** Last sign-in at or after this instant. */
  signedInSince: InstantQuerySchema,
  /** No sign-in at or after this instant, which includes users who never signed in. */
  notSignedInSince: InstantQuerySchema,
  neverSignedIn: BooleanQuerySchema.optional(),
  sort: z.enum(['email', 'verified', 'lastLogin', 'createdAt']).optional(),
  order: SortOrderSchema,
});

export type AdminUserListQuery = z.infer<typeof AdminUserListQuerySchema>;

export const AdminSessionListQuerySchema = PaginationQuerySchema.extend({
  /** Matches IP address, user agent or device name. */
  search: SearchQuerySchema,
  usedSince: InstantQuerySchema,
  notUsedSince: InstantQuerySchema,
  expiresBefore: InstantQuerySchema,
  sort: z.enum(['ipAddress', 'lastUsedAt', 'expiresAt']).optional(),
  order: SortOrderSchema,
});

export type AdminSessionListQuery = z.infer<typeof AdminSessionListQuerySchema>;

// Bounds on created_at, half-open: `from` inclusive, `to` exclusive. Both optional, so
// an export with neither is the whole trail.
export const AuthEventExportQuerySchema = z
  .object({
    from: z.iso.datetime({ offset: true }).optional(),
    to: z.iso.datetime({ offset: true }).optional(),
  })
  .refine((query) => !query.from || !query.to || query.from < query.to, {
    message: '`from` must be before `to`',
  });
