/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { Op, type Transaction } from 'sequelize';

import { Session } from '../models/sessions.js';
import { User } from '../models/users.js';

/** What a session exchanged from another records when that parent ends (ADR 0003, X4). */
export const PARENT_SESSION_ENDED = 'parent_session_ended';

const MIN_REVOKE_PASSES = 2;
const MAX_REVOKE_PASSES = 5;
const MAX_CHAIN_STEPS = 10_000;

/**
 * Ends every session the given users hold, including one a refresh is creating right now.
 *
 * Reading the sessions and revoking them row by row left a gap: a refresh landing between
 * the read and the writes created a replacement nothing revoked. The bulk update closes
 * most of that, and the per-user cutoff closes the rest, because a session created at or
 * before it is refused wherever a session is accepted, whether or not its row was caught.
 *
 * The cutoff is written first so there is no moment where the rows are revoked and a
 * session minted from one of them still passes.
 */
export async function revokeAllSessionsForUsers(
  userIds: string | string[],
  reason: string,
  transaction?: Transaction,
): Promise<number> {
  const revokedAt = new Date();

  await User.update(
    { sessionsRevokedBefore: revokedAt },
    { where: { id: userIds }, ...(transaction ? { transaction } : {}) },
  );

  const [revoked] = await Session.update(
    { revokedAt, revokedReason: reason },
    { where: { userId: userIds, revokedAt: null }, ...(transaction ? { transaction } : {}) },
  );

  return revoked;
}

// Follows the caller's session to the head of the sign-in it belongs to: through the parent
// an exchanged session was minted from, then forward through rotations, so a refresh of the
// caller's own chain mid-revoke does not sign the caller out.
async function currentHeadOf(sessionId: string): Promise<string> {
  let current = await Session.findByPk(sessionId);
  let steps = 0;

  while (current?.parentSessionId && steps < MAX_CHAIN_STEPS) {
    current = await Session.findByPk(current.parentSessionId);
    steps += 1;
  }

  while (current?.replacedBySessionId && steps < MAX_CHAIN_STEPS) {
    current = await Session.findByPk(current.replacedBySessionId);
    steps += 1;
  }

  return current?.id ?? sessionId;
}

/**
 * Ends every sign-in the user holds except the one `keepSessionId` belongs to.
 *
 * Only chain heads are revoked, and exchanged sessions are left to end with their parent. A
 * rotation inserts its replacement before claiming the row it replaces, so a replacement one
 * pass's snapshot missed is visible to the next. At least two passes run, and more while a
 * pass still finds something, bounded so a client refreshing in a loop cannot hold this
 * open.
 */
export async function revokeOtherSessions(
  userId: string,
  keepSessionId: string,
  reason: string,
): Promise<number> {
  let total = 0;

  for (let pass = 0; pass < MAX_REVOKE_PASSES; pass++) {
    const keep = await currentHeadOf(keepSessionId);
    const [revoked] = await Session.update(
      { revokedAt: new Date(), revokedReason: reason },
      {
        where: {
          userId,
          id: { [Op.ne]: keep },
          revokedAt: null,
          replacedBySessionId: null,
          parentSessionId: null,
        },
      },
    );

    total += revoked;
    if (revoked === 0 && pass >= MIN_REVOKE_PASSES - 1) break;
  }

  return total;
}

/**
 * Whether a revoke-all for the session's owner happened at or after the session began.
 * A session with no creation time is treated as revoked, so a malformed row fails closed.
 */
export function isRevokedByCutoff(
  session: Pick<Session, 'createdAt'>,
  sessionsRevokedBefore: Date | null | undefined,
): boolean {
  if (!sessionsRevokedBefore) return false;
  if (!session.createdAt) return true;

  return new Date(session.createdAt).getTime() <= new Date(sessionsRevokedBefore).getTime();
}

/**
 * Ends every session a client exchanged for, including superseded rows (ADR 0003). Used when
 * exchange is turned off for the client, or the client is disabled or deleted.
 */
export async function revokeSessionsExchangedBy(
  clientId: string,
  reason: string,
  transaction?: Transaction,
): Promise<number> {
  const [revoked] = await Session.update(
    { revokedAt: new Date(), revokedReason: reason },
    {
      where: { exchangeClientId: clientId, revokedAt: null },
      ...(transaction ? { transaction } : {}),
    },
  );

  return revoked;
}
