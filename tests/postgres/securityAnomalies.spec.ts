import { randomUUID } from 'crypto';
import type { Request, Response } from 'express';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { getSecurityAnomalies } from '../../src/controllers/internalSecurity.js';
import { getSequelize, initializeModels } from '../../src/models/index.js';
import { lookupRefFor } from '../../src/services/decoyPrincipal.js';

// Seeded in April 2001 and read through a window on it, so rows other files write stay out.
const at = (time: string) => new Date(`2001-04-05T${time}.000Z`);
const window = { from: '2001-04-01T00:00:00.000Z', to: '2001-04-30T00:00:00.000Z' };

const recovered = randomUUID();
const abandoned = randomUUID();
const guessed = randomUUID();

async function event(
  label: string,
  type: string,
  time: string,
  extra: Record<string, unknown> = {},
) {
  const row: Record<string, unknown> = {
    id: randomUUID(),
    type,
    ip_address: '198.51.100.1',
    user_agent: 'Agent',
    created_at: at(time),
    updated_at: at(time),
    ...extra,
    metadata: JSON.stringify({ label, ...((extra.metadata as object) ?? {}) }),
  };
  const columns = Object.keys(row);

  await getSequelize().query(
    `INSERT INTO auth_events (${columns.map((column) => `"${column}"`).join(', ')})
     VALUES (${columns.map((column) => `:${column}`).join(', ')})`,
    { replacements: row },
  );
}

function decoy(label: string, time: string, address: string | null) {
  return event(label, 'login_failed', time, {
    metadata: {
      reason: 'No user found for identifier',
      decoy: true,
      ...(address ? { lookupRef: lookupRefFor(address, 'email') } : {}),
    },
  });
}

function signUp(time: string, ...lookupRefs: string[]) {
  return event('sign-up', 'user_created', time, { metadata: { lookupRefs } });
}

const ref = (address: string) => lookupRefFor(address, 'email');

async function feed() {
  let body: { suspiciousEvents: { metadata: { label: string } }[]; total: number } | undefined;
  const res = {
    status: () => res,
    json: (value: typeof body) => {
      body = value;
      return res;
    },
  } as unknown as Response;

  await getSecurityAnomalies({ query: { ...window } } as unknown as Request, res);

  return {
    total: body!.total,
    labels: body!.suspiciousEvents.map((row) => row.metadata.label).sort(),
  };
}

beforeAll(async () => {
  await initializeModels();

  // One mistyped code, then the right one.
  await event('recovered-typo', 'verify_otp_failed', '09:00:10', { attempt_id: recovered });
  await event('recovered-success', 'verify_otp_success', '09:00:30', { attempt_id: recovered });

  await event('abandoned', 'verify_otp_failed', '09:10:00', { attempt_id: abandoned });

  // Past the allowance, a success is listed with every failure before it.
  for (const [index, time] of ['09:20:00', '09:20:10', '09:20:20'].entries()) {
    await event(`guessed-${index}`, 'verify_otp_failed', time, { attempt_id: guessed });
  }
  await event('guessed-success', 'verify_otp_success', '09:20:30', { attempt_id: guessed });

  await event('no-attempt', 'verify_otp_failed', '09:30:00');

  await decoy('decoy-then-sign-up', '10:00:00', 'new@example.com');
  await signUp('10:00:01', ref('new@example.com'));

  // A client that retries the lookup before registering.
  await decoy('retried-0', '10:10:00', 'retry@example.com');
  await decoy('retried-1', '10:10:05', 'retry@example.com');
  await signUp('10:10:10', ref('retry@example.com'));

  await event('decoy-by-phone', 'login_failed', '10:20:00', {
    metadata: {
      reason: 'No user found for identifier',
      decoy: true,
      lookupRef: lookupRefFor('+15555550100', 'phone'),
    },
  });
  await signUp('10:20:05', ref('phone@example.com'), lookupRefFor('+15555550100', 'phone'));

  // Each probe followed by a throwaway sign-up from the same client explains none of them.
  for (const index of [0, 1, 2]) {
    await decoy(`enumeration-${index}`, `11:00:${index}0`, `victim-${index}@example.com`);
    await signUp(`11:00:${index}5`, ref(`junk-${index}@example.com`));
  }

  await decoy('decoy-alone', '12:00:00', 'alone@example.com');

  await decoy('decoy-long-before', '13:00:00', 'slow@example.com');
  await signUp('13:11:00', ref('slow@example.com'));

  // Recorded before lookups carried a reference.
  await decoy('decoy-legacy', '14:00:00', null);
  await signUp('14:00:01', ref('legacy@example.com'));

  await event('probe', 'request_suspicious', '15:00:00');
});

afterAll(async () => {
  await getSequelize().close();
});

describe('security anomaly feed against the migrated schema', () => {
  it('leaves out recovered typos and lookups of an address then registered, and lists the rest', async () => {
    const { total, labels } = await feed();

    expect(labels).toEqual(
      [
        'abandoned',
        'decoy-alone',
        'decoy-legacy',
        'decoy-long-before',
        'enumeration-0',
        'enumeration-1',
        'enumeration-2',
        'guessed-0',
        'guessed-1',
        'guessed-2',
        'no-attempt',
        'probe',
      ].sort(),
    );
    expect(total).toBe(labels.length);
  });
});
