import { randomUUID } from 'crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { getSequelize, initializeModels } from '../../src/models/index.js';
import { Session } from '../../src/models/sessions.js';
import { User } from '../../src/models/users.js';
import {
  AdminSessionListQuerySchema,
  AdminUserListQuerySchema,
} from '../../src/schemas/admin.query.js';
import {
  sessionListOrder,
  sessionListWhere,
  userListOrder,
  userListWhere,
} from '../../src/services/adminListQueries.js';

const DOMAIN = 'admin-list-filters.test';
const HOUR = 60 * 60 * 1000;
const DAY = 24 * HOUR;
const ago = (ms: number) => new Date(Date.now() - ms);
const ahead = (ms: number) => new Date(Date.now() + ms);

async function addUser(name: string, values: Partial<User> = {}) {
  return User.create({ email: `${name}@${DOMAIN}`, phone: null, ...values });
}

async function addSession(user: User, values: Record<string, unknown> = {}) {
  return Session.create({
    userId: user.id,
    mode: 'server',
    refreshTokenLookup: randomUUID().replaceAll('-', ''),
    ipAddress: '203.0.113.1',
    userAgent: `${DOMAIN} agent`,
    lastUsedAt: new Date(),
    expiresAt: ahead(7 * DAY),
    idleExpiresAt: ahead(DAY),
    ...values,
  });
}

async function users(params: Record<string, unknown>) {
  const query = AdminUserListQuerySchema.parse({ search: DOMAIN, ...params });
  const where = userListWhere(query);
  const [rows, total] = await Promise.all([
    User.findAll({
      where,
      order: userListOrder(query),
      limit: query.limit,
      offset: query.offset,
    }),
    User.count({ where }),
  ]);

  return { names: rows.map((row) => row.email.split('@')[0]), total };
}

async function sessions(params: Record<string, unknown>) {
  const query = AdminSessionListQuerySchema.parse({ search: DOMAIN, ...params });
  const rows = await Session.findAll({
    where: sessionListWhere(query),
    order: sessionListOrder(query),
  });

  return rows.map((row) => row.ipAddress);
}

beforeAll(async () => {
  await initializeModels();

  const recent = await addUser('recent', {
    roles: ['user', 'admin'],
    verified: true,
    lastLogin: ago(HOUR),
  });
  const longLived = await addUser('long_lived', {
    roles: ['user'],
    verified: true,
    lastLogin: ago(60 * DAY),
  });
  const lapsed = await addUser('lapsed', { roles: ['admin:read'], lastLogin: ago(40 * DAY) });
  await addUser('never', { roles: [] });

  await addSession(recent, { ipAddress: '203.0.113.1', lastUsedAt: ago(HOUR / 2) });
  await addSession(longLived, {
    ipAddress: '203.0.113.2',
    lastUsedAt: ago(2 * DAY),
    expiresAt: ahead(HOUR),
  });
  await addSession(lapsed, { ipAddress: '203.0.113.3', revokedAt: new Date() });
  await addSession(lapsed, { ipAddress: '203.0.113.4', expiresAt: ago(HOUR) });
});

afterAll(async () => {
  await Session.destroy({ where: { userAgent: `${DOMAIN} agent` } });
  await getSequelize().query('DELETE FROM users WHERE email LIKE :pattern', {
    replacements: { pattern: `%@${DOMAIN}` },
  });
});

describe('user list filters', () => {
  it('matches a role exactly', async () => {
    expect(await users({ role: 'admin' })).toEqual({ names: ['recent'], total: 1 });
  });

  it('finds users with and without a usable session', async () => {
    expect((await users({ activeSession: 'true', sort: 'email' })).names).toEqual([
      'long_lived',
      'recent',
    ]);
    expect((await users({ activeSession: 'false', sort: 'email' })).names).toEqual([
      'lapsed',
      'never',
    ]);
  });

  it('does not count an idle-expired session as active', async () => {
    const user = await addUser('idle');
    const session = await addSession(user, { idleExpiresAt: ago(HOUR) });

    expect((await users({ activeSession: 'true' })).names).not.toContain('idle');
    await session.destroy();
    await user.destroy();
  });

  it('filters by last sign-in, counting never signed in as not signed in since', async () => {
    const since = ago(DAY).toISOString();

    expect((await users({ signedInSince: since })).names).toEqual(['recent']);
    expect((await users({ notSignedInSince: since, sort: 'email' })).names).toEqual([
      'lapsed',
      'long_lived',
      'never',
    ]);
    expect((await users({ neverSignedIn: 'true' })).names).toEqual(['never']);
  });

  it('combines filters', async () => {
    expect(
      (await users({ verified: 'true', notSignedInSince: ago(30 * DAY).toISOString() })).names,
    ).toEqual(['long_lived']);
  });

  it('sorts missing sign-ins last in both directions', async () => {
    expect((await users({ sort: 'lastLogin', order: 'desc' })).names).toEqual([
      'recent',
      'lapsed',
      'long_lived',
      'never',
    ]);
    expect((await users({ sort: 'lastLogin' })).names.at(-1)).toBe('never');
  });

  it('pages through ties without repeating or losing a row', async () => {
    const pages = await Promise.all(
      [0, 1, 2, 3].map((offset) => users({ sort: 'verified', limit: 1, offset })),
    );

    expect(new Set(pages.flatMap((page) => page.names)).size).toBe(4);
    expect(pages[0].total).toBe(4);
  });

  it('treats wildcards in a search as text', async () => {
    expect((await users({ search: `long_lived@${DOMAIN}` })).total).toBe(1);
    expect((await users({ search: `r%t@${DOMAIN}` })).total).toBe(0);
  });
});

describe('session list filters', () => {
  it('returns only live sessions, most recently used first', async () => {
    expect(await sessions({})).toEqual(['203.0.113.1', '203.0.113.2']);
  });

  it('filters by address, use and expiry', async () => {
    expect(await sessions({ search: '113.2' })).toEqual(['203.0.113.2']);
    expect(await sessions({ usedSince: ago(HOUR).toISOString() })).toEqual(['203.0.113.1']);
    expect(await sessions({ notUsedSince: ago(DAY).toISOString() })).toEqual(['203.0.113.2']);
    expect(await sessions({ expiresBefore: ahead(DAY).toISOString() })).toEqual(['203.0.113.2']);
  });

  it('sorts by address', async () => {
    expect(await sessions({ sort: 'ipAddress', order: 'desc' })).toEqual([
      '203.0.113.2',
      '203.0.113.1',
    ]);
  });
});
