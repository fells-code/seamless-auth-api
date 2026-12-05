import { literal, Op } from 'sequelize';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import { Session } from '../../../src/models/sessions.js';
import { AuthEventService } from '../../../src/services/authEventService.js';
import {
  enforceConcurrentSessionLimit,
  EVICTION_REASON,
  withConcurrentSessionSlot,
} from '../../../src/services/concurrentSessionPolicy.js';
import { revokeOrphanedChildSessions } from '../../../src/services/sessionService.js';

const NOW = new Date('2026-08-30T12:00:00.000Z');

let started = 0;

function head(id: string, chainStartedAt = new Date(NOW.getTime() - 60_000 + started++)) {
  return { id, chainStartedAt, createdAt: chainStartedAt };
}

function req() {
  return { ip: '127.0.0.1', headers: {}, get: () => undefined } as never;
}

function evictedIds() {
  return (Session.update as any).mock.calls
    .filter(([values]: any[]) => values.revokedReason === EVICTION_REASON)
    .map(([, options]: any[]) => options.where.id);
}

beforeEach(() => {
  (Session.findAll as any).mockResolvedValue([]);
  (Session.update as any).mockResolvedValue([1]);
});

describe('when no limit is configured', () => {
  it.each([[null], [undefined], [0]])('does nothing for %s', async (limit) => {
    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: limit as number | null | undefined,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(0);
    // Not even a lookup: an uncapped deployment should not pay for this on every
    // sign-in.
    expect(Session.findAll).not.toHaveBeenCalled();
  });

  // A negative value cannot arrive through the schema, but the enforcement runs on
  // whatever the config row holds, so it fails open rather than evicting everything.
  it('does nothing for a negative limit', async () => {
    expect(
      await enforceConcurrentSessionLimit({ userId: 'user-1', limit: -3, req: req(), now: NOW }),
    ).toBe(0);
    expect(Session.findAll).not.toHaveBeenCalled();
  });
});

describe('when the user is below the limit', () => {
  it('leaves existing sessions alone', async () => {
    (Session.findAll as any).mockResolvedValue([head('s-1')]);

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 3,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(0);
    expect(Session.update).not.toHaveBeenCalled();
    expect(AuthEventService.log).not.toHaveBeenCalled();
  });
});

describe('when the user is at the limit', () => {
  it('revokes the oldest head, conditionally, to make room for the new session', async () => {
    (Session.findAll as any).mockResolvedValue([head('s-oldest'), head('s-newer')]);

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 2,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(1);
    expect(Session.update).toHaveBeenCalledTimes(1);
    expect(Session.update).toHaveBeenCalledWith(
      { revokedAt: NOW, revokedReason: EVICTION_REASON },
      { where: { id: 's-oldest', revokedAt: null, replacedBySessionId: null } },
    );
    expect(revokeOrphanedChildSessions).toHaveBeenCalledWith(
      expect.objectContaining({ id: 's-oldest' }),
    );
  });

  // A refresh writes a new row, so ordering by the row let a session that refreshes
  // often stay newest forever.
  it('asks for active sessions by when their sign-in started', async () => {
    (Session.findAll as any).mockResolvedValue([head('s-1')]);

    await enforceConcurrentSessionLimit({ userId: 'user-1', limit: 1, req: req(), now: NOW });

    expect(Session.findAll).toHaveBeenCalledWith({
      where: {
        userId: 'user-1',
        revokedAt: null,
        replacedBySessionId: null,
        parentSessionId: null,
        expiresAt: { [Op.gt]: NOW },
      },
      order: [
        [literal('COALESCE("chainStartedAt", "createdAt")'), 'ASC'],
        ['createdAt', 'ASC'],
      ],
    });
  });

  it('records an auth event naming the session it ended', async () => {
    (Session.findAll as any).mockResolvedValue([head('s-oldest')]);

    await enforceConcurrentSessionLimit({ userId: 'user-1', limit: 1, req: req(), now: NOW });

    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({
        userId: 'user-1',
        type: 'session_evicted',
        metadata: expect.objectContaining({ sessionId: 's-oldest', limit: 1, activeBefore: 1 }),
      }),
    );
  });
});

describe('when a refresh rotates the oldest while it is evicted', () => {
  it('follows the chain to the replacement and evicts that', async () => {
    (Session.findAll as any).mockResolvedValue([head('s-old')]);
    (Session.update as any).mockResolvedValueOnce([0]).mockResolvedValueOnce([1]);
    (Session.findByPk as any).mockImplementation(async (id: string) =>
      id === 's-old'
        ? { id: 's-old', revokedAt: null, replacedBySessionId: 's-new' }
        : { id: 's-new', revokedAt: null, replacedBySessionId: null },
    );

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 1,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(1);
    expect(evictedIds()).toEqual(['s-old', 's-new']);
    expect(AuthEventService.log).toHaveBeenCalledWith(
      expect.objectContaining({ metadata: expect.objectContaining({ sessionId: 's-new' }) }),
    );
  });

  it.each([
    ['revoked meanwhile', { id: 's-old', revokedAt: NOW, replacedBySessionId: 's-new' }],
    ['gone', null],
  ])('counts nothing when the chain was %s', async (_label, row) => {
    (Session.findAll as any).mockResolvedValue([head('s-old')]);
    (Session.update as any).mockResolvedValue([0]);
    (Session.findByPk as any).mockResolvedValue(row);

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 1,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(0);
    expect(AuthEventService.log).not.toHaveBeenCalled();
  });
});

describe('when a refresh has inserted a replacement it has not claimed yet', () => {
  // Both heads carry the chain's start. Counted as two, they cost an unrelated session its slot.
  it('counts the sign-in once and evicts both of its heads when it is the oldest', async () => {
    const chainStart = new Date(NOW.getTime() - 120_000);
    (Session.findAll as any).mockResolvedValue([
      head('s-a', chainStart),
      head('s-a-next', chainStart),
      head('s-b'),
    ]);

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 2,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(2);
    expect(evictedIds()).toEqual(['s-a', 's-a-next']);
  });

  it('falls back to the row creation time for a chain with no recorded start', async () => {
    (Session.findAll as any).mockResolvedValue([
      { id: 's-legacy', chainStartedAt: null, createdAt: new Date(NOW.getTime() - 300_000) },
      head('s-b'),
    ]);

    await enforceConcurrentSessionLimit({ userId: 'user-1', limit: 2, req: req(), now: NOW });

    expect(evictedIds()).toEqual(['s-legacy']);
  });

  it('leaves the user alone when the sign-ins fit', async () => {
    const chainStart = new Date(NOW.getTime() - 120_000);
    (Session.findAll as any).mockResolvedValue([
      head('s-b', new Date(NOW.getTime() - 180_000)),
      head('s-a', chainStart),
      head('s-a-next', chainStart),
    ]);

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 3,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(0);
  });
});

describe('when the user is over the limit', () => {
  // Lowering the limit leaves users above it. They should converge on the next
  // sign-in rather than shedding one session per login forever.
  it('evicts everything above the limit in one pass', async () => {
    (Session.findAll as any).mockResolvedValue(['s-1', 's-2', 's-3', 's-4'].map((id) => head(id)));

    const evicted = await enforceConcurrentSessionLimit({
      userId: 'user-1',
      limit: 2,
      req: req(),
      now: NOW,
    });

    expect(evicted).toBe(3);
    expect(evictedIds()).toEqual(['s-1', 's-2', 's-3']);
    expect(AuthEventService.log).toHaveBeenCalledTimes(3);
  });
});

describe('when eviction fails', () => {
  // Failing an authentication over housekeeping is worse than briefly exceeding
  // the cap, so the sign-in continues.
  it('reports nothing evicted rather than throwing', async () => {
    (Session.findAll as any).mockRejectedValue(new Error('database is down'));

    await expect(
      enforceConcurrentSessionLimit({ userId: 'user-1', limit: 1, req: req(), now: NOW }),
    ).resolves.toBe(0);
  });
});

describe('withConcurrentSessionSlot', () => {
  const outer = { id: 'outer' };
  const savepoint = { id: 'savepoint' };
  let sequelize: { transaction: ReturnType<typeof vi.fn>; query: ReturnType<typeof vi.fn> };

  beforeEach(() => {
    sequelize = {
      transaction: vi.fn(async (...args: any[]) => {
        const fn = args[args.length - 1];
        return fn(args.length === 2 ? savepoint : outer);
      }),
      query: vi.fn(async () => []),
    };
    (Session as any).sequelize = sequelize;
  });

  afterEach(() => {
    delete (Session as any).sequelize;
  });

  it('creates without a transaction or lock when no limit is set', async () => {
    const create = vi.fn(async () => 'created');

    await expect(
      withConcurrentSessionSlot({ userId: 'user-1', limit: null, req: req() }, create),
    ).resolves.toBe('created');

    expect(create).toHaveBeenCalledWith();
    expect(sequelize.transaction).not.toHaveBeenCalled();
  });

  it('locks the user, evicts in a savepoint and creates in the same transaction', async () => {
    (Session.findAll as any).mockResolvedValue([head('s-oldest')]);
    const create = vi.fn(async () => 'created');

    const created = await withConcurrentSessionSlot(
      { userId: 'user-1', limit: 1, req: req(), now: NOW },
      create,
    );

    expect(created).toBe('created');
    expect(sequelize.query).toHaveBeenCalledWith(
      'SELECT pg_advisory_xact_lock(:lockClass, hashtext(:userId))',
      expect.objectContaining({
        replacements: expect.objectContaining({ userId: 'user-1' }),
        transaction: outer,
      }),
    );
    expect(sequelize.transaction).toHaveBeenCalledWith(
      { transaction: outer },
      expect.any(Function),
    );
    expect(Session.findAll).toHaveBeenCalledWith(
      expect.objectContaining({ transaction: savepoint }),
    );
    expect(Session.update).toHaveBeenCalledWith(expect.anything(), {
      where: { id: 's-oldest', revokedAt: null, replacedBySessionId: null },
      transaction: savepoint,
    });
    expect(create).toHaveBeenCalledWith(outer);

    // The cascade and the audit event read the eviction as committed, so they follow it.
    const createOrder = create.mock.invocationCallOrder[0];
    expect((AuthEventService.log as any).mock.invocationCallOrder[0]).toBeGreaterThan(createOrder);
    expect((revokeOrphanedChildSessions as any).mock.invocationCallOrder[0]).toBeGreaterThan(
      createOrder,
    );
  });

  it('still creates the session when the eviction fails', async () => {
    (Session.findAll as any).mockRejectedValue(new Error('database is down'));
    const create = vi.fn(async () => 'created');

    await expect(
      withConcurrentSessionSlot({ userId: 'user-1', limit: 1, req: req() }, create),
    ).resolves.toBe('created');

    expect(create).toHaveBeenCalledWith(outer);
    expect(AuthEventService.log).not.toHaveBeenCalled();
  });
});
