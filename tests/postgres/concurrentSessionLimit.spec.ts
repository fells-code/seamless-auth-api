import { randomUUID } from 'crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { getSequelize, initializeModels } from '../../src/models/index.js';
import {
  enforceConcurrentSessionLimit,
  EVICTION_REASON,
  withConcurrentSessionSlot,
} from '../../src/services/concurrentSessionPolicy.js';
import { claimSessionRotation } from '../../src/services/sessionService.js';

type Models = Awaited<ReturnType<typeof initializeModels>>;

let Session: Models['Session'];
let User: Models['User'];

const req = { ip: '127.0.0.1', headers: {}, get: () => undefined } as never;

async function createUser() {
  const id = randomUUID();
  await User.create({ id, email: `limit-${id}@example.com`, phone: null });
  return id;
}

function sessionAttributes(userId: string, chainStartedAt: Date) {
  const now = Date.now();
  return {
    userId,
    mode: 'server' as const,
    refreshTokenLookup: randomUUID(),
    expiresAt: new Date(now + 3_600_000),
    idleExpiresAt: new Date(now + 3_600_000),
    lastUsedAt: new Date(now),
    chainStartedAt,
  };
}

async function liveHeads(userId: string) {
  return Session.findAll({ where: { userId, revokedAt: null, replacedBySessionId: null } });
}

beforeAll(async () => {
  ({ Session, User } = await initializeModels());
});

afterAll(async () => {
  await getSequelize().close();
});

describe('the concurrent session limit', () => {
  it('evicts the sign-in that started first, however recently it refreshed', async () => {
    const userId = await createUser();
    const started = new Date(Date.now() - 60_000);
    const first = await Session.create(sessionAttributes(userId, started));
    const second = await Session.create(sessionAttributes(userId, new Date(Date.now() - 30_000)));
    // The first sign-in refreshes, so its head is now the newest row.
    const firstNext = await Session.create(sessionAttributes(userId, started));
    await claimSessionRotation(first, firstNext.id);

    const evicted = await enforceConcurrentSessionLimit({ userId, limit: 2, req });

    expect(evicted).toBe(1);
    await firstNext.reload();
    expect(firstNext.revokedReason).toBe(EVICTION_REASON);
    await second.reload();
    expect(second.revokedAt).toBeNull();
  });

  it('lets parallel sign-ins at the limit leave only the limit live', async () => {
    const userId = await createUser();
    await Session.create(sessionAttributes(userId, new Date(Date.now() - 60_000)));

    await Promise.all(
      Array.from({ length: 4 }, () =>
        withConcurrentSessionSlot({ userId, limit: 1, req }, (transaction) =>
          Session.create(sessionAttributes(userId, new Date()), { transaction }),
        ),
      ),
    );

    expect(await liveHeads(userId)).toHaveLength(1);
  });

  it('evicts the replacement when a refresh rotates the oldest mid-eviction', async () => {
    const userId = await createUser();
    const started = new Date(Date.now() - 60_000);
    const oldest = await Session.create(sessionAttributes(userId, started));
    const replacement = await Session.create(sessionAttributes(userId, started));

    await Promise.all([
      claimSessionRotation(oldest, replacement.id),
      withConcurrentSessionSlot({ userId, limit: 1, req }, (transaction) =>
        Session.create(sessionAttributes(userId, new Date()), { transaction }),
      ),
    ]);

    const heads = await liveHeads(userId);
    expect(heads).toHaveLength(1);
    expect(heads[0].id).not.toBe(replacement.id);
  });
});

describe('a refresh caught between inserting and claiming', () => {
  it('counts as one sign-in, so no other session is evicted for it', async () => {
    const userId = await createUser();
    const other = await Session.create(sessionAttributes(userId, new Date(Date.now() - 120_000)));
    const started = new Date(Date.now() - 60_000);
    await Session.create(sessionAttributes(userId, started));
    // The replacement a refresh has inserted and not yet linked.
    await Session.create(sessionAttributes(userId, started));

    const evicted = await enforceConcurrentSessionLimit({ userId, limit: 3, req });

    expect(evicted).toBe(0);
    await other.reload();
    expect(other.revokedAt).toBeNull();
  });
});
