/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { getDashboardMetrics } from '../controllers/internalDashboard.js';
import {
  getAuthEventSummary,
  getAuthEventTimeseries,
  getFunnelMetricsSummary,
  getGroupedEventSummary,
  getLifetimeMetricsSummary,
  getLoginStats,
  getSignInMetricsSummary,
} from '../controllers/internalMetrics.js';
import { getSecurityAnomalies } from '../controllers/internalSecurity.js';
import { createRouter } from '../lib/createRouter.js';
import { requireAdmin } from '../middleware/requireAdmin.js';
import { ErrorSchema } from '../schemas/generic.responses.js';
import {
  DashboardMetricsQuerySchema,
  FunnelMetricsQuerySchema,
  MetricsQuerySchema,
  SecurityAnomaliesQuerySchema,
} from '../schemas/internal.query.js';
import {
  AuthEventSummaryResponseSchema,
  AuthEventTimeseriesResponseSchema,
  DashboardMetricsResponseSchema,
  FunnelMetricsResponseSchema,
  GroupedAuthEventSummaryResponseSchema,
  LifetimeMetricsResponseSchema,
  LoginStatsResponseSchema,
  SecurityAnomaliesResponseSchema,
  SignInMetricsResponseSchema,
} from '../schemas/internalMetrics.responses.js';

const internalRouter = createRouter('/internal');

internalRouter.get(
  '/auth-events/summary',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    tags: ['Internal'],
    schemas: {
      query: MetricsQuerySchema,
      response: {
        200: AuthEventSummaryResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getAuthEventSummary,
);

internalRouter.get(
  '/auth-events/timeseries',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    tags: ['Internal'],
    schemas: {
      query: MetricsQuerySchema,
      response: {
        200: AuthEventTimeseriesResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getAuthEventTimeseries,
);

internalRouter.get(
  '/auth-events/login-stats',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    tags: ['Internal'],
    schemas: {
      query: MetricsQuerySchema,
      response: {
        200: LoginStatsResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getLoginStats,
);

internalRouter.get(
  '/security/anomalies',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    summary: 'Detect suspicious activity',
    description:
      'Failed and suspicious auth events in [from, to), newest first. Defaults to the last 24 hours. `total` counts every match in the window, not just this page.',
    tags: ['Internal'],
    schemas: {
      query: SecurityAnomaliesQuerySchema,
      response: {
        200: SecurityAnomaliesResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getSecurityAnomalies,
);

internalRouter.get(
  '/metrics/dashboard',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    summary: 'Dashboard metrics',
    description:
      'Headline figures. The `*24h` fields always cover the last 24 hours. `newUsers`, `loginSuccess`, `loginFailed`, `successRate`, `otpUsage` and `passkeyUsage` cover [from, to), which defaults to the last 24 hours, and `window` says which period that was.',
    tags: ['Internal'],
    schemas: {
      query: DashboardMetricsQuerySchema,
      response: {
        200: DashboardMetricsResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getDashboardMetrics,
);

internalRouter.get(
  '/metrics/lifetime',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    summary: 'Lifetime metrics',
    description:
      'Totals since the deployment started counting. Kept by database triggers as rows are written, so audit retention and deleted users do not lower them. `countedSince` is the earliest row covered, which is later than the first day when retention pruned events before an upgrade.',
    tags: ['Internal'],
    schemas: {
      response: {
        200: LifetimeMetricsResponseSchema,
        500: ErrorSchema,
      },
    },
  },
  getLifetimeMetricsSummary,
);

internalRouter.get(
  '/auth-events/grouped',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    summary: 'Auth Event metrics grouped',
    tags: ['Internal'],
    schemas: {
      query: MetricsQuerySchema,
      response: {
        200: GroupedAuthEventSummaryResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getGroupedEventSummary,
);

internalRouter.get(
  '/metrics/funnel',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    summary: 'Funnel metrics',
    description:
      'Time to registration, time to login and passkey adoption over a window. Each block carries the count it was computed over.',
    tags: ['Internal'],
    schemas: {
      query: FunnelMetricsQuerySchema,
      response: {
        200: FunnelMetricsResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getFunnelMetricsSummary,
);

internalRouter.get(
  '/metrics/sign-ins',
  {
    auth: 'access',
    middleware: [requireAdmin('read')],
    summary: 'Sign-in outcomes by method, device class, mail provider and owner',
    description:
      'How many sign-in attempts succeeded and failed over a window, per method, device class, mail provider and owner flag, with where attempts stop. Counted per attempt rather than per event.',
    tags: ['Internal'],
    schemas: {
      query: FunnelMetricsQuerySchema,
      response: {
        200: SignInMetricsResponseSchema,
        400: ErrorSchema,
        500: ErrorSchema,
      },
    },
  },
  getSignInMetricsSummary,
);

export default internalRouter.router;
