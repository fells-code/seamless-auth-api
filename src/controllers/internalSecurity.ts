/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { Request, Response } from 'express';
import { literal, Op } from 'sequelize';

import { AuthEvent } from '../models/authEvents.js';
import {
  FAILURE_EVENT_TYPES,
  SIGN_IN_FAILURE_TYPES,
  SIGN_IN_SUCCESS_TYPES,
} from '../schemas/authEvent.types.js';
import { serializeAuthEvents } from '../services/authEventSerialization.js';
import { DECOY_NO_USER_REASON } from '../services/decoyPrincipal.js';
import getLogger from '../utils/logger.js';
import { resolveMetricsWindow } from './internalDashboard.js';

const logger = getLogger('internalSecurity');

/**
 * Rows one call will return.
 *
 * Bounded because the matched set can be driven by callers: failed sign-ins and
 * suspicious requests are recorded per attempt, so one busy attacker can make a day's
 * window large.
 */
const ANOMALY_LIMIT = 200;

/**
 * Sign-in failures an attempt may have and still read as friction once it succeeds. Past
 * this, every failure in the attempt is listed, since a success after many wrong answers
 * is what a guessed code looks like.
 */
export const RECOVERED_FAILURE_ALLOWANCE = 2;

/** How soon after an unknown-identifier `/login` a sign-up for that address explains it. */
export const DECOY_SIGN_UP_WINDOW_MINUTES = 10;

// Matched by the row alias Sequelize gives the model in both the page and count queries.
const RECOVERED_SIGN_IN_FAILURE = `
  "AuthEvent"."type" IN (:signInFailureTypes)
  AND "AuthEvent"."attempt_id" IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM auth_events succeeded
    WHERE succeeded.attempt_id = "AuthEvent"."attempt_id"
      AND succeeded.type IN (:signInSuccessTypes)
      AND succeeded.created_at >= "AuthEvent"."created_at"
  )
  AND (
    SELECT COUNT(*) FROM auth_events failed
    WHERE failed.attempt_id = "AuthEvent"."attempt_id"
      AND failed.type IN (:signInFailureTypes)
  ) <= :recoveredFailureAllowance
`;

// Matched on the address, not the client: a sign-up for some other address says nothing
// about this lookup, and registering the probed address itself teaches a prober nothing.
const DECOY_BEFORE_SIGN_UP = `
  "AuthEvent"."type" = 'login_failed'
  AND "AuthEvent"."metadata"->>'decoy' = 'true'
  AND "AuthEvent"."metadata"->>'reason' = :decoyNoUserReason
  AND "AuthEvent"."metadata"->>'lookupRef' IS NOT NULL
  AND EXISTS (
    SELECT 1 FROM auth_events signed_up
    WHERE signed_up.type = 'user_created'
      AND signed_up.created_at > "AuthEvent"."created_at"
      AND signed_up.created_at <= "AuthEvent"."created_at"
        + make_interval(mins => :decoySignUpWindowMinutes)
      AND signed_up.metadata->'lookupRefs'
        @> jsonb_build_array("AuthEvent"."metadata"->>'lookupRef')
  )
`;

/**
 * Leaves out rows that are recorded faithfully but are not signals: a failure inside an
 * attempt that went on to sign in after a slip or two, and the decoy `/login` a client
 * makes for an address it then registers. Both rows stay in the audit trail and the
 * event log; only this feed and its total skip them.
 */
export const EXPECTED_FRICTION = literal(
  // COALESCE so a row the predicates cannot decide (a NULL somewhere) is listed, not dropped.
  `NOT COALESCE((${RECOVERED_SIGN_IN_FAILURE}) OR (${DECOY_BEFORE_SIGN_UP}), false)`,
);

export const EXPECTED_FRICTION_REPLACEMENTS = {
  signInFailureTypes: [...SIGN_IN_FAILURE_TYPES],
  signInSuccessTypes: [...SIGN_IN_SUCCESS_TYPES],
  recoveredFailureAllowance: RECOVERED_FAILURE_ALLOWANCE,
  decoyNoUserReason: DECOY_NO_USER_REASON,
  decoySignUpWindowMinutes: DECOY_SIGN_UP_WINDOW_MINUTES,
};

export const getSecurityAnomalies = async (req: Request, res: Response) => {
  const { limit = ANOMALY_LIMIT, offset = 0 } = req.query as unknown as {
    limit?: number;
    offset?: number;
  };
  const { start, end } = resolveMetricsWindow(req.query as { from?: string; to?: string });

  try {
    // Derived from AUTH_EVENT_TYPES. The hand-maintained list searched for five names
    // nothing emitted (jwks_failed, otp_failed, recovery_otp_failed, user_data_failed,
    // and bearer_token_failed, which the auth gate now does emit) while missing
    // verify_otp_failed, totp_failed, magic_link_failed, and logout_failed.
    const FAILURE_TYPES = FAILURE_EVENT_TYPES;

    const { rows, count } = await AuthEvent.findAndCountAll({
      where: {
        created_at: { [Op.gte]: start, [Op.lt]: end },
        [Op.or]: [
          {
            type: {
              [Op.in]: FAILURE_TYPES,
            },
          },
          {
            type: {
              [Op.like]: '%suspicious%',
            },
          },
        ],
        [Op.and]: [EXPECTED_FRICTION],
      },
      replacements: EXPECTED_FRICTION_REPLACEMENTS,
      attributes: ['user_id', 'type', 'ip_address', 'user_agent', 'metadata', 'created_at'],
      order: [['created_at', 'DESC']],
      limit,
      offset,
    });

    return res.json({
      suspiciousEvents: serializeAuthEvents(rows),
      // Every match in the window, not the page size, so a caller can tell there is more.
      total: count,
      window: { from: start.toISOString(), to: end.toISOString() },
      limit,
      offset,
    });
  } catch {
    logger.error(`Failed to get security events`);
    return res.status(500).json({ error: 'Failed to detect anomalies' });
  }
};
