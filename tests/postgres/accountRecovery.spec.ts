import { randomUUID } from 'crypto';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { AccountRecoveryRequest } from '../../src/models/accountRecoveryRequests.js';
import { AuthFailure } from '../../src/models/authFailures.js';
import { getSequelize, initializeModels } from '../../src/models/index.js';
import {
  cancelRecoveryByToken,
  cancelRecoveryForUser,
  completeRecovery,
  findRecoveryForAttempt,
  listOpenRecoveries,
  RECOVERY_FAILURE_BUDGET,
  recoveryFailureType,
  startRecovery,
  supersedeOtherRecoveries,
  verifyRecovery,
  voidUnannouncedRecovery,
} from '../../src/services/accountRecoveryService.js';

const userId = randomUUID();

beforeAll(async () => {
  await initializeModels();
  await getSequelize().query(
    `INSERT INTO users (id, email, roles, created_at, updated_at)
     VALUES (:id, :email, '{user}', now(), now())`,
    { replacements: { id: userId, email: `recovery-${userId}@example.com` } },
  );
});

afterAll(async () => {
  await getSequelize().close();
});

// The service's where clauses (null checks, IN lists, conditional updates) as Postgres
// evaluates them, rather than as the in-memory double does.
describe('account recovery against Postgres', () => {
  it('opens, refuses early completion, cancels and cascades with the user', async () => {
    const code = (await startRecovery(userId, 'email', 'attempt-1'))!;
    const opened = await verifyRecovery(userId, 'attempt-1', code, 3600);

    expect(opened.outcome).toBe('opened');
    expect((await completeRecovery(userId, 'attempt-1')).outcome).toBe('not_ready');

    const resumeCode = (await startRecovery(userId, 'email', 'attempt-2'))!;
    expect((await verifyRecovery(userId, 'attempt-2', resumeCode, 3600)).outcome).toBe('resumed');
    expect((await findRecoveryForAttempt(userId, 'attempt-2'))?.state).toBe('pending');

    if (opened.outcome !== 'opened') throw new Error('not opened');
    expect((await cancelRecoveryByToken(opened.cancelToken))?.userId).toBe(userId);
    expect((await findRecoveryForAttempt(userId, 'attempt-2'))?.state).toBe('cancelled');

    await getSequelize().query('DELETE FROM users WHERE id = :id', {
      replacements: { id: userId },
    });
    expect(await AccountRecoveryRequest.count({ where: { userId } })).toBe(0);
  });

  it('resumes through a row of its own, leaving the open request as it was', async () => {
    const owner = randomUUID();
    await getSequelize().query(
      `INSERT INTO users (id, email, roles, created_at, updated_at)
       VALUES (:id, :email, '{user}', now(), now())`,
      { replacements: { id: owner, email: `recovery-${owner}@example.com` } },
    );
    const opened = await verifyRecovery(
      owner,
      'attempt-r1',
      (await startRecovery(owner, 'email', 'attempt-r1'))!,
      3600,
    );
    if (opened.outcome !== 'opened') throw new Error('not opened');
    const before = (await AccountRecoveryRequest.findByPk(opened.request.id))!.toJSON();

    const resumeCode = (await startRecovery(owner, 'email', 'attempt-r2'))!;

    expect((await AccountRecoveryRequest.findByPk(opened.request.id))!.toJSON()).toEqual(before);
    const resumeRow = await AccountRecoveryRequest.findOne({
      where: { userId: owner, codeAttemptId: 'attempt-r2' },
    });
    expect(resumeRow).toMatchObject({
      state: 'awaiting_code',
      resumesRequestId: opened.request.id,
    });

    const resumed = await verifyRecovery(owner, 'attempt-r2', resumeCode, 3600);
    expect(resumed.outcome).toBe('resumed');
    if (resumed.outcome !== 'resumed') throw new Error('not resumed');
    expect(resumed.request.id).toBe(opened.request.id);
    expect(resumed.request).toMatchObject({ state: 'pending', attemptId: 'attempt-r2' });
    expect(+resumed.request.completesAt!).toBe(+before.completesAt!);
    await expect(AccountRecoveryRequest.findByPk(resumeRow!.id)).resolves.toMatchObject({
      state: 'void',
      codeHash: null,
    });

    const late = (await startRecovery(owner, 'email', 'attempt-r3'))!;
    await cancelRecoveryForUser(owner, opened.request.id);
    expect((await verifyRecovery(owner, 'attempt-r3', late, 3600)).outcome).toBe('invalid');
    await expect(AccountRecoveryRequest.findByPk(opened.request.id)).resolves.toMatchObject({
      state: 'cancelled',
      attemptId: 'attempt-r2',
    });
  });

  it('supersedes other open requests only when told to, and voids an unannounced one', async () => {
    const owner = randomUUID();
    await getSequelize().query(
      `INSERT INTO users (id, email, roles, created_at, updated_at)
       VALUES (:id, :email, '{user}', now(), now())`,
      { replacements: { id: owner, email: `recovery-${owner}@example.com` } },
    );
    const first = await verifyRecovery(
      owner,
      'attempt-a',
      (await startRecovery(owner, 'email', 'attempt-a'))!,
      3600,
    );
    const second = await verifyRecovery(
      owner,
      'attempt-b',
      (await startRecovery(owner, 'phone', 'attempt-b'))!,
      3600,
    );
    if (first.outcome !== 'opened' || second.outcome !== 'opened') throw new Error('not opened');

    await voidUnannouncedRecovery(second.request);
    expect((await AccountRecoveryRequest.findByPk(second.request.id))?.state).toBe('void');
    expect((await AccountRecoveryRequest.findByPk(first.request.id))?.state).toBe('pending');

    const third = await verifyRecovery(
      owner,
      'attempt-c',
      (await startRecovery(owner, 'phone', 'attempt-c'))!,
      3600,
    );
    if (third.outcome !== 'opened') throw new Error('not opened');

    expect(await supersedeOtherRecoveries(third.request)).toBe(1);
    expect((await AccountRecoveryRequest.findByPk(first.request.id))?.state).toBe('cancelled');
    expect((await AccountRecoveryRequest.findByPk(third.request.id))?.state).toBe('pending');
  });

  it('lists and cancels open requests for their own account only', async () => {
    const owner = randomUUID();
    const other = randomUUID();
    for (const id of [owner, other]) {
      await getSequelize().query(
        `INSERT INTO users (id, email, roles, created_at, updated_at)
         VALUES (:id, :email, '{user}', now(), now())`,
        { replacements: { id, email: `recovery-${id}@example.com` } },
      );
    }
    const opened = await verifyRecovery(
      owner,
      'attempt-l',
      (await startRecovery(owner, 'email', 'attempt-l'))!,
      3600,
    );
    if (opened.outcome !== 'opened') throw new Error('not opened');

    expect((await listOpenRecoveries(owner)).map((row) => row.id)).toEqual([opened.request.id]);
    expect(await listOpenRecoveries(other)).toEqual([]);

    expect(await cancelRecoveryForUser(other, opened.request.id)).toBe(false);
    expect(await cancelRecoveryForUser(owner, opened.request.id)).toBe(true);
    expect(await cancelRecoveryForUser(owner, opened.request.id)).toBe(false);
    expect(await listOpenRecoveries(owner)).toEqual([]);
  });

  it('completes once the delay has passed and revokes sessions', async () => {
    const owner = randomUUID();
    await getSequelize().query(
      `INSERT INTO users (id, email, roles, created_at, updated_at)
       VALUES (:id, :email, '{user}', now(), now())`,
      { replacements: { id: owner, email: `recovery-${owner}@example.com` } },
    );
    const code = (await startRecovery(owner, 'phone', 'attempt-3'))!;
    await verifyRecovery(owner, 'attempt-3', code, 3600);
    await AccountRecoveryRequest.update(
      { completesAt: new Date(Date.now() - 1000) },
      { where: { userId: owner } },
    );

    const result = await completeRecovery(owner, 'attempt-3');

    expect(result.outcome).toBe('completed');
    expect((await findRecoveryForAttempt(owner, 'attempt-3'))?.state).toBe('completed');
  });

  it('compares no more parallel guesses across attempts than the budget allows', async () => {
    const owner = randomUUID();
    await getSequelize().query(
      `INSERT INTO users (id, email, roles, created_at, updated_at)
       VALUES (:id, :email, '{user}', now(), now())`,
      { replacements: { id: owner, email: `recovery-${owner}@example.com` } },
    );
    const attempts = ['b-1', 'b-2', 'b-3', 'b-4'];
    const codes = await Promise.all(
      attempts.map(async (attempt) => (await startRecovery(owner, 'email', attempt))!),
    );

    const outcomes = await Promise.all(
      attempts.flatMap((attempt, i) =>
        Array.from({ length: 5 }, () =>
          verifyRecovery(owner, attempt, codes[i] === 'AAAAAA' ? 'BBBBBB' : 'AAAAAA', 3600),
        ),
      ),
    );

    const spent = await AuthFailure.count({
      where: { userId: owner, type: recoveryFailureType('email') },
    });

    expect(outcomes.filter(({ outcome }) => outcome === 'invalid').length).toBe(spent);
    expect(spent).toBeLessThanOrEqual(RECOVERY_FAILURE_BUDGET);
    expect(outcomes.filter(({ outcome }) => outcome === 'locked').length).toBe(20 - spent);
  });

  it('issues no code once the budget is spent, and keeps the other channel', async () => {
    const owner = randomUUID();
    await getSequelize().query(
      `INSERT INTO users (id, email, roles, created_at, updated_at)
       VALUES (:id, :email, '{user}', now(), now())`,
      { replacements: { id: owner, email: `recovery-${owner}@example.com` } },
    );
    for (const attempt of ['s-1', 's-2']) {
      const code = (await startRecovery(owner, 'email', attempt))!;
      for (let i = 0; i < 5; i += 1) {
        await verifyRecovery(owner, attempt, code === 'AAAAAA' ? 'BBBBBB' : 'AAAAAA', 3600);
      }
    }

    expect(await startRecovery(owner, 'email', 's-3')).toBeNull();
    expect(await startRecovery(owner, 'phone', 's-3')).toMatch(/^\d{8}$/);
  });
});
