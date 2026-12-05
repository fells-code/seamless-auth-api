/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { Request, Response } from 'express';
import { Op, UniqueConstraintError, WhereOptions } from 'sequelize';

import { getSystemConfig } from '../config/getSystemConfig.js';
import { wantsExternalDelivery } from '../lib/externalDelivery.js';
import { unavailableRoles } from '../lib/scopedRoles.js';
import { AuthEvent, AuthEventAttributes } from '../models/authEvents.js';
import { Credential } from '../models/credentials.js';
import { getSequelize } from '../models/index.js';
import { Session } from '../models/sessions.js';
import { TotpCredential } from '../models/totpCredentials.js';
import { User } from '../models/users.js';
import { AdminUserListQuerySchema } from '../schemas/admin.query.js';
import {
  CreateUserSchema,
  DeviceReplacementRecoverySchema,
  ImportUsersRequestSchema,
  UpdateUserSchema,
} from '../schemas/admin.requests.js';
import { authEventTypesFor, SUSPICIOUS_EVENT_TYPES } from '../schemas/authEvent.types.js';
import { AuthEventQuerySchema } from '../schemas/internal.query.js';
import { refuseLastAdminChange, wouldLeaveNoAdmin } from '../services/adminContinuity.js';
import {
  serializeApiUser,
  serializeCredential,
  serializeSession,
} from '../services/apiResponseSerializers.js';
import { streamAuthEventExport } from '../services/auditExport.js';
import { verifyAuthEventChain } from '../services/auditIntegrity.js';
import { serializeAuthEvents } from '../services/authEventSerialization.js';
import { AuthEventService } from '../services/authEventService.js';
import {
  auditIdentityChanges,
  detectIdentityChanges,
  revokeSessionsForIdentityChange,
  sendIdentityChangeNotices,
} from '../services/identityChangeService.js';
import { revokeAllSessionsForUsers } from '../services/sessionRevocation.js';
import { revokeSessionChain } from '../services/sessionService.js';
import { importUsers as runUserImport } from '../services/userImportService.js';
import type { AuthenticatedRequest } from '../types/types.js';
import { RouteRequest, ServiceRequest } from '../types/types.js';
import getLogger from '../utils/logger.js';
import { redactMetadata } from '../utils/redaction.js';
import { isValidPhoneNumber, normalizePhoneNumber } from '../utils/utils.js';

const logger = getLogger('admin');

/**
 * Rejects roles the instance does not list in `available_roles`. Enforcement never
 * matches an off-list role, so without this a typo like `admin:reed` is stored,
 * grants nothing, and reports no error.
 *
 * An unreadable or empty catalog skips the check rather than rejecting everything.
 * This is a typo guardrail, not an access control, so failing open cannot grant
 * access that `roleGrantsAccess` would not already refuse, and it keeps a config
 * glitch from locking every role assignment out.
 */
async function rejectUnavailableRoles(roles: string[] | undefined, res: Response) {
  if (!roles?.length) return false;

  const available = (await getSystemConfig())?.available_roles ?? [];

  if (!available.length) {
    logger.warn('available_roles is empty; skipping role assignment validation');
    return false;
  }

  const unavailable = unavailableRoles(roles, available);

  if (!unavailable.length) return false;

  res.status(400).json({
    error: 'Invalid roles',
    message: `Roles not available on this instance: ${unavailable.join(', ')}`,
    details: { roles: unavailable, availableRoles: available },
  });

  return true;
}

/**
 * The administrator behind an admin request.
 *
 * Admin routes run behind bearer auth, so this is present in practice. It stays
 * nullable because service-token callers have no user attached.
 */
function actingAdminId(req: Request): string | null {
  return (req as AuthenticatedRequest).user?.id ?? null;
}

export const getUsers = async (req: ServiceRequest, res: Response) => {
  // Re-parsed rather than read straight off `req.query`: `defineRoute` has already
  // validated it, so this cannot fail, and it is how the coerced numbers recover their
  // types on an Express query whose values are otherwise strings.
  const { limit, offset, search } = AdminUserListQuerySchema.parse(req.query);

  const where: WhereOptions<User> = search
    ? {
        [Op.or]: [
          { email: { [Op.iLike]: `%${search}%` } },
          { phone: { [Op.iLike]: `%${search}%` } },
        ],
      }
    : {};

  const [users, total] = await Promise.all([
    await User.findAll({
      where,
      attributes: [
        'id',
        'email',
        'phone',
        'revoked',
        'emailVerified',
        'phoneVerified',
        'verified',
        'lastLogin',
        'roles',
        'createdAt',
        'updatedAt',
      ],
      limit,
      offset,
    }),
    User.count({ where }),
  ]);

  return res.json({
    users: (users ?? []).map(serializeApiUser),
    total,
  });
};

export const createUser = async (req: Request, res: Response) => {
  const parsed = CreateUserSchema.safeParse(req.body);

  if (!parsed.success) {
    return res.status(400).json({
      error: 'Invalid payload',
      details: parsed.error,
    });
  }

  const { email, phone, roles } = parsed.data;
  const normalizedEmail = email.toLowerCase();
  const normalizedPhone = phone ? normalizePhoneNumber(phone) : null;

  if (phone && (!normalizedPhone || !isValidPhoneNumber(phone))) {
    return res.status(400).json({
      error: 'Invalid payload',
      details: { phone: 'Invalid phone number' },
    });
  }

  if (await rejectUnavailableRoles(roles, res)) {
    return;
  }

  try {
    const existing = await User.findOne({ where: { email: normalizedEmail } });

    if (existing) {
      return res.status(409).json({ error: 'User already exists' });
    }

    const user = await User.create({
      email: normalizedEmail,
      phone: normalizedPhone,
      roles: roles ?? [],
    });

    return res.status(201).json({ user: serializeApiUser(user) });
  } catch (err) {
    // The lookup above and the insert are two statements, so two administrators
    // creating the same address, or one client retrying a request that had already
    // succeeded, both pass the lookup and both insert. The loser is told what the
    // sequential duplicate is told, because the same thing is true: the account exists.
    // The unique index also covers `phone`, which the lookup does not check at all.
    if (err instanceof UniqueConstraintError) {
      return res.status(409).json({ error: 'User already exists' });
    }

    logger.error(`Failed to create user. Reason: ${err}`);
    return res.status(500).json({ error: 'Failed to create user' });
  }
};

export const importUsers = async (req: Request, res: Response) => {
  const request = ImportUsersRequestSchema.parse(req.body);
  const response = await runUserImport(request);

  if (!response.dryRun) {
    const actorUserId = actingAdminId(req);

    for (const result of response.results) {
      if (result.status !== 'created' && result.status !== 'updated') continue;

      await AuthEventService.log({
        userId: result.userId ?? null,
        actorUserId,
        subjectEmail: result.email,
        type: 'admin_user_imported',
        req,
        metadata: {
          source: response.source,
          status: result.status,
          changes: result.changes ?? [],
          ...(result.externalId ? { externalId: result.externalId } : {}),
        },
      });
    }

    await AuthEventService.log({
      actorUserId,
      type: 'admin_user_import_completed',
      req,
      metadata: { source: response.source, summary: response.summary },
    });
  }

  return res.status(200).json(response);
};

export const deleteUser = async (req: ServiceRequest, res: Response) => {
  logger.info('Internal deletion call made.');
  const { userId } = req.body ?? {};

  if (!userId) {
    return res.status(404).json({ error: 'User not found.' });
  }

  try {
    const user = await User.findOne({
      where: {
        id: userId,
      },
    });

    if (user && (await wouldLeaveNoAdmin(user, null))) {
      return refuseLastAdminChange({
        req,
        res,
        targetUserId: user.id,
        actorUserId: actingAdminId(req),
        action: 'delete',
      });
    }

    if (user) {
      // Awaited so the audit event below records a deletion that actually happened,
      // and so a failure surfaces as a 500 rather than a success with the row intact.
      await user.destroy();
      logger.info('User deleted from database through the seamless auth portal.');

      await AuthEventService.log({
        userId,
        actorUserId: actingAdminId(req),
        type: 'user_deleted',
        req,
        metadata: { targetUser: userId },
      });
    } else {
      logger.error(`Failed to destory a seemingly valid user via the portal`);
    }

    return res.status(200).json({ message: 'Success' });
  } catch (error: unknown) {
    logger.error(`Failed to delete user. Error: ${error}`);
    return res.status(500).json({ error: 'Failed' });
  }
};

export const updateUser = async (req: ServiceRequest, res: Response) => {
  const { userId } = req.params;

  if (!userId) {
    logger.error('Missing user id for updating user');
    return res.status(400).json({ error: 'Bad request' });
  }

  const parsed = UpdateUserSchema.safeParse(req.body);

  if (!parsed.success || Object.keys(parsed.data).length === 0) {
    logger.error(`Failed to parse update user body. ${JSON.stringify(redactMetadata(req.body))}`);
    return res.status(400).json({
      error: 'Invalid update payload',
      details: parsed.error,
    });
  }

  if (await rejectUnavailableRoles(parsed.data.roles, res)) {
    return;
  }

  try {
    const user = await User.findByPk(userId);

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (parsed.data.roles && (await wouldLeaveNoAdmin(user, parsed.data.roles))) {
      return refuseLastAdminChange({
        req,
        res,
        targetUserId: user.id,
        actorUserId: actingAdminId(req),
        action: 'role_change',
      });
    }

    const before = user.toJSON();
    const updateData: Record<string, unknown> = { ...parsed.data };
    const phoneSupplied = Object.prototype.hasOwnProperty.call(parsed.data, 'phone');
    const phoneVerifiedSupplied = Object.prototype.hasOwnProperty.call(
      parsed.data,
      'phoneVerified',
    );

    if (phoneSupplied) {
      const nextPhone = parsed.data.phone;

      if (nextPhone === null) {
        updateData.phone = null;
        updateData.phoneVerified = false;
        updateData.phoneVerificationToken = null;
        updateData.phoneVerificationTokenExpiry = null;
      } else if (typeof nextPhone === 'string') {
        const normalizedPhone = normalizePhoneNumber(nextPhone);

        if (!normalizedPhone || !isValidPhoneNumber(nextPhone)) {
          return res.status(400).json({
            error: 'Invalid update payload',
            details: { phone: 'Invalid phone number' },
          });
        }

        updateData.phone = normalizedPhone;
        updateData.phoneVerificationToken = null;
        updateData.phoneVerificationTokenExpiry = null;

        if (normalizedPhone !== user.phone && !phoneVerifiedSupplied) {
          updateData.phoneVerified = false;
        }
      }
    }

    if (
      updateData.phoneVerified === true &&
      (phoneSupplied ? updateData.phone : user.phone) === null
    ) {
      return res.status(400).json({
        error: 'Invalid update payload',
        details: { phoneVerified: 'Cannot verify a missing phone number' },
      });
    }

    const identityChanges = detectIdentityChanges(user, updateData);

    try {
      let revokedSessions = 0;

      if (identityChanges.length > 0) {
        // One transaction, so a failed revocation cannot leave the new address stored
        // and the change undetectable on a retry.
        await User.sequelize!.transaction(async (transaction) => {
          await user.update(updateData, { transaction });
          revokedSessions = await revokeSessionsForIdentityChange(user.id, transaction);
        });
      } else {
        await user.update(updateData);
      }

      const notices =
        identityChanges.length > 0
          ? await sendIdentityChangeNotices(identityChanges, {
              external: wantsExternalDelivery(req),
            })
          : [];

      await AuthEventService.log({
        userId,
        actorUserId: actingAdminId(req),
        type: 'internal_user_updated_by_owner',
        req,
        metadata: {
          before,
          after: updateData,
          targetUser: userId,
          ...(identityChanges.length > 0
            ? {
                identityChanges: auditIdentityChanges(identityChanges),
                revokedSessions,
                notices,
              }
            : {}),
        },
      });
    } catch (error) {
      // Email is unique, and a phone is once verified, so another account can hold either.
      if (error instanceof UniqueConstraintError) {
        res.status(409).json({ error: 'Email or phone number already in use' });
        return;
      }

      logger.error(`Failed to update user ${error}`);
      res.status(500).json({ error: 'Failed to update user' });
      return;
    }

    res.status(200).json({ user: serializeApiUser(user) });
    return;
  } catch {
    logger.error('Failed to find user');
    res.status(400).json({ error: 'Could not update users' });
  }
};

export const getUserDetail = async (req: ServiceRequest, res: Response) => {
  const { userId } = req.params;

  const user = await User.findByPk(userId);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  const now = new Date();

  const sessions = await Session.findAll({
    where: {
      userId,
      revokedAt: null,
      replacedBySessionId: null,
      expiresAt: {
        [Op.gt]: now,
      },
    },
  });

  const credentials = await Credential.findAll({
    where: { userId },
  });

  const events = await AuthEvent.findAll({
    where: { user_id: userId },
    limit: 50,
    order: [['created_at', 'DESC']],
  });

  return res.json({
    user: serializeApiUser(user),
    sessions: sessions.map((session) => serializeSession(session)),
    credentials: credentials.map(serializeCredential),
    events: serializeAuthEvents(events),
  });
};

/**
 * How much of a user's history the related-device lookup reads.
 *
 * The distinct addresses and agents come out of recent activity rather than out of
 * everything the account has ever done: the unbounded read grew with the account, and
 * the values then became an `IN` list of the same size, which a long-lived user can
 * push past the bind-parameter ceiling.
 */
const ANOMALY_EVENT_SCAN_LIMIT = 500;
const ANOMALY_IDENTIFIER_LIMIT = 50;

export const getUserAnomalies = async (req: Request, res: Response) => {
  const { userId } = req.params;

  try {
    const userEvents = await AuthEvent.findAll({
      where: { user_id: userId },
      attributes: ['ip_address', 'user_agent'],
      order: [['created_at', 'DESC']],
      limit: ANOMALY_EVENT_SCAN_LIMIT,
    });

    const ips = [
      ...new Set(userEvents.map((e) => e.ip_address).filter((v): v is string => !!v)),
    ].slice(0, ANOMALY_IDENTIFIER_LIMIT);

    const agents = [
      ...new Set(userEvents.map((e) => e.user_agent).filter((v): v is string => !!v)),
    ].slice(0, ANOMALY_IDENTIFIER_LIMIT);

    const suspiciousEvents = await AuthEvent.findAll({
      where: {
        type: { [Op.like]: '%suspicious%' },
        [Op.or]: [
          { user_id: userId },
          { ip_address: { [Op.in]: ips ?? [] } },
          { user_agent: { [Op.in]: agents ?? [] } },
        ],
      },
      order: [['created_at', 'DESC']],
      limit: 50,
    });

    return res.json({
      suspiciousEvents: serializeAuthEvents(suspiciousEvents),
      relatedIps: Array.from(ips),
      relatedAgents: Array.from(agents),
    });
  } catch {
    return res.status(500).json({ error: 'Failed to fetch anomalies' });
  }
};

export const listUserSessions = async (req: Request, res: Response) => {
  const { userId } = req.params;

  const now = new Date();

  try {
    const sessions = await Session.findAll({
      where: {
        userId,
        revokedAt: null,
        replacedBySessionId: null,
        expiresAt: {
          [Op.gt]: now,
        },
      },
    });

    return res.json({
      sessions: sessions.map((session) => serializeSession(session)),
      total: sessions.length,
    });
  } catch (err) {
    logger.error(`Failed to fetch sessions: ${err}`);
    return res.status(500).json({ error: 'Failed to fetch sessions' });
  }
};

export const revokeAllUserSessions = async (req: RouteRequest, res: Response) => {
  const { userId } = req.params;

  try {
    const revokedSessions = await revokeAllSessionsForUsers(userId, 'admin_revoke_all');

    logger.info('All sessions revoked for user');

    await AuthEventService.log({
      userId,
      actorUserId: actingAdminId(req),
      type: 'admin_session_revoked',
      req,
      metadata: {
        targetUser: userId,
        revokedSessions,
        scope: 'all',
      },
    });

    return res.json({ message: 'Success' });
  } catch (err) {
    logger.error(`Failed to revoke sessions: ${err}`);
    return res.status(500).json({ error: 'Failed to revoke sessions' });
  }
};

export const revokeUserSessionById = async (req: Request, res: Response) => {
  const { id } = req.params;

  try {
    const session = await Session.findOne({
      where: {
        id,
        revokedAt: null,
      },
    });

    if (!session) {
      return res.status(404).json({ error: 'Session not found' });
    }

    // Walked to the head, because the row the admin listed may have rotated since (#592).
    await revokeSessionChain(session, 'admin_revoke');

    await AuthEventService.log({
      userId: session.userId,
      actorUserId: actingAdminId(req),
      type: 'admin_session_revoked',
      req,
      metadata: {
        targetUser: session.userId,
        sessionId: session.id,
      },
    });

    return res.json({ message: 'Success' });
  } catch (err) {
    logger.error(`Failed to revoke session: ${err}`);
    return res.status(500).json({ error: 'Failed to revoke session' });
  }
};

export const recoverUserForDeviceReplacement = async (req: RouteRequest, res: Response) => {
  const { userId } = req.params;
  const parsed = DeviceReplacementRecoverySchema.safeParse(req.body ?? {});

  if (!parsed.success) {
    return res.status(400).json({
      error: 'Invalid recovery payload',
      details: parsed.error,
    });
  }

  const user = await User.findByPk(userId);

  if (!user) {
    return res.status(404).json({ error: 'User not found' });
  }

  const { revokeSessions, removePasskeys, disableTotp, proofing } = parsed.data;
  let revokedSessions = 0;
  let removedCredentials = 0;
  let disabledTotpCredentials = 0;

  if (revokeSessions) {
    revokedSessions = await revokeAllSessionsForUsers(userId, 'admin_device_replacement');
  }

  if (removePasskeys) {
    const credentials = await Credential.findAll({ where: { userId } });

    for (const credential of credentials) {
      await credential.destroy();
    }

    removedCredentials = credentials.length;
  }

  if (disableTotp) {
    const [count] = await TotpCredential.update(
      { enabled: false },
      {
        where: {
          userId,
          enabled: true,
        },
      },
    );

    disabledTotpCredentials = count;
  }

  await AuthEventService.log({
    userId,
    actorUserId: actingAdminId(req),
    type: 'admin_device_replacement_recovery',
    req,
    metadata: {
      targetUser: userId,
      proofing: {
        method: proofing.method,
        evidenceRef: proofing.evidenceRef,
        ...(proofing.approver ? { approver: proofing.approver } : {}),
      },
      actions: {
        revokeSessions,
        removePasskeys,
        disableTotp,
      },
      revokedSessions,
      removedCredentials,
      disabledTotpCredentials,
    },
  });

  return res.json({
    userId,
    revokedSessions,
    removedCredentials,
    disabledTotpCredentials,
  });
};

export const listAllSessions = async (req: Request, res: Response) => {
  const { limit = 10, offset = 0 } = req.query;

  const now = new Date();

  const where = {
    revokedAt: null,
    replacedBySessionId: null,
    expiresAt: {
      [Op.gt]: now,
    },
  };

  const [sessions, total] = await Promise.all([
    Session.findAll({
      where: where,
      limit: Number(limit),
      offset: Number(offset),
    }),
    Session.count({ where }),
  ]);

  const response = sessions.map((session) => serializeSession(session));

  return res.json({ sessions: response, total });
};

export const getDatabaseSize = async () => {
  const [result] = await getSequelize().query(`
    SELECT pg_database_size(current_database()) as size
  `);

  return Number((result as { size: string }[])[0].size);
};

/**
 * Expands a shorthand filter into the event types it covers.
 *
 * The groups are derived from AUTH_EVENT_TYPES rather than hand-listed. The previous
 * literals named types nothing emits (`otp_failed`, `webauthn_login_suspicious`,
 * `service_token_suspicious`) while omitting emitted ones, so the `otp` filter missed
 * every `verify_otp_*` and `mfa_otp_*` event and `suspicious` missed most of the set.
 */
function expandType(type?: string): string[] {
  if (!type) return [];

  if (type === 'login') return authEventTypesFor('login');
  if (type === 'otp') return authEventTypesFor('otp', 'verify_otp', 'mfa_otp');
  if (type === 'webauthn') return authEventTypesFor('webauthn');
  if (type === 'magicLink') return authEventTypesFor('magic_link');
  if (type === 'suspicious') return [...SUSPICIOUS_EVENT_TYPES];

  return [type];
}

export const exportAuthEvents = async (req: Request, res: Response) => {
  const { from, to } = req.query as { from?: string; to?: string };
  const authReq = req as AuthenticatedRequest;

  // Recorded before the first byte is sent, so a bulk read of the trail is itself in it
  // whether or not the download completes.
  await AuthEventService.log({
    userId: authReq.user.id,
    actorUserId: authReq.user.id,
    type: 'informational',
    req,
    metadata: { action: 'auth_events_exported', from: from ?? null, to: to ?? null },
  });

  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  res.status(200);
  res.setHeader('Content-Type', 'application/x-ndjson; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="auth-events-${stamp}.ndjson"`);
  res.setHeader('Cache-Control', 'no-store');

  try {
    await streamAuthEventExport({
      from: from ? new Date(from) : undefined,
      to: to ? new Date(to) : undefined,
      write: (line) =>
        new Promise<void>((resolve) => {
          if (res.write(line)) resolve();
          else res.once('drain', resolve);
        }),
    });
    res.end();
  } catch (error) {
    logger.error(`Audit event export failed: ${error}`);
    // Headers are gone by now, so the only way left to say the file is incomplete is to
    // end it without the manifest line, which every complete export finishes with.
    res.end();
  }
};

export const getAuthEventIntegrity = async (_req: Request, res: Response) => {
  try {
    return res.json(await verifyAuthEventChain());
  } catch (error) {
    logger.error(`Failed to verify the audit chain: ${error}`);
    return res.status(500).json({ error: 'Failed to verify the audit chain' });
  }
};

export const getAuthEvents = async (req: ServiceRequest, res: Response) => {
  const parsed = AuthEventQuerySchema.safeParse(req.query);

  if (!parsed.success) {
    return res.status(400).json({ error: 'Invalid query params' });
  }

  const { limit, offset, userId, actorUserId, sessionId, type, from, to } = parsed.data;

  const where: WhereOptions<AuthEventAttributes> = {};

  if (type) {
    const rawType = req.query.type;
    const raw: string[] = Array.isArray(rawType)
      ? rawType.filter((v): v is string => typeof v === 'string')
      : typeof rawType === 'string'
        ? [rawType]
        : [];

    const expanded = raw.flatMap(expandType);

    where.type = {
      [Op.in]: expanded,
    };
  }

  if (from || to) {
    where.created_at = {
      ...(from ? { [Op.gte]: new Date(from) } : {}),
      ...(to ? { [Op.lte]: new Date(to) } : {}),
    };
  }

  if (userId) where.user_id = userId;
  if (actorUserId) where.actor_user_id = actorUserId;
  if (sessionId) where.session_id = sessionId;

  try {
    const [events, total] = await Promise.all([
      AuthEvent.findAll({
        where,
        order: [['created_at', 'DESC']],
        limit,
        offset,
      }),
      AuthEvent.count({
        where,
      }),
    ]);

    return res.json({ events: serializeAuthEvents(events), total });
  } catch (err) {
    logger.error(`Failed to fetch auth events: ${err}`);
    res.status(500).json({ error: 'Failed to fetch events' });
  }
};

export const getCredentialsCount = async (req: ServiceRequest, res: Response) => {
  logger.info('Internal credential count call made.');
  try {
    const credentialCount = await Credential.count();

    return res.json({ count: credentialCount || 0 });
  } catch (err) {
    logger.error(`Failed to fetch credential count: ${err}`);
    res.status(500).json({ error: 'Failed to fetch credential count' });
  }
};
