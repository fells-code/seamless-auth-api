import { randomUUID } from 'crypto';
import fs from 'fs';
import os from 'os';
import path from 'path';
import request from 'supertest';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { invalidateSystemConfigCache } from '../../src/config/getSystemConfig.js';
import { Credential } from '../../src/models/credentials.js';
import { getSequelize, initializeModels } from '../../src/models/index.js';
import { Session } from '../../src/models/sessions.js';
import { TotpCredential } from '../../src/models/totpCredentials.js';
import { User } from '../../src/models/users.js';
import { buildSystemConfig } from '../factories/systemConfigFactory.js';

type App = Awaited<ReturnType<typeof import('../../src/app.js').createApp>>;
type Tokens = typeof import('../../src/lib/token.js');

let app: App;
let tokens: Tokens;
const savedEnv: Record<string, string | undefined> = {};

const MINUTE_MS = 60_000;

beforeAll(async () => {
  for (const [key, value] of Object.entries({
    ISSUER: 'http://localhost:5312',
    DISABLE_AUTH_RATE_LIMITS: 'true',
    SEAMLESS_DEV_KEYS_DIR: fs.mkdtempSync(path.join(os.tmpdir(), 'seamless-keys-')),
  })) {
    savedEnv[key] = process.env[key];
    process.env[key] = value;
  }

  await initializeModels();

  for (const [key, value] of Object.entries(buildSystemConfig())) {
    await getSequelize().query(
      `INSERT INTO system_config (key, value, "createdAt", "updatedAt")
       VALUES (:key, CAST(:value AS jsonb), now(), now())
       ON CONFLICT (key) DO NOTHING`,
      { replacements: { key, value: JSON.stringify(value) } },
    );
  }
  invalidateSystemConfigCache();

  tokens = await import('../../src/lib/token.js');
  const { initDevSigningKey } = await import('../../src/utils/signingKeyStore.js');
  const { createApp } = await import('../../src/app.js');
  initDevSigningKey();
  app = await createApp();
});

afterAll(async () => {
  await getSequelize().query(`DELETE FROM users WHERE email LIKE :pattern`, {
    replacements: { pattern: '%@enroll-after-sign-in.test' },
  });
  invalidateSystemConfigCache();
  for (const [key, value] of Object.entries(savedEnv)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
  await getSequelize().close();
});

beforeEach(() => {
  invalidateSystemConfigCache();
});

/** A new account that signed in a minute ago, as a first sign-up does. */
async function signedInMinuteAgo() {
  const user = await User.create({
    email: `${randomUUID()}@enroll-after-sign-in.test`,
    phone: null,
    roles: ['user'],
  } as never);
  const signedInAt = new Date(Date.now() - MINUTE_MS);
  const session = await Session.create({
    userId: user.id,
    mode: 'server',
    refreshTokenLookup: randomUUID().replaceAll('-', ''),
    expiresAt: new Date(Date.now() + 3_600_000),
    idleExpiresAt: new Date(Date.now() + 3_600_000),
    lastUsedAt: new Date(),
    chainStartedAt: signedInAt,
    authTime: signedInAt,
  });
  const token = await tokens.signAccessToken(session.id, user.id, ['user'], null);

  return { user, token };
}

function addPasskey(userId: string) {
  return Credential.create({
    id: randomUUID(),
    userId,
    publicKey: Buffer.from('key'),
    counter: 0,
  } as never);
}

async function backdatePasskeys(userId: string) {
  await getSequelize().query('UPDATE credentials SET "createdAt" = :at WHERE "userId" = :userId', {
    replacements: { at: new Date(Date.now() - 24 * 60 * MINUTE_MS), userId },
  });
}

function generateRecoveryCodes(token: string) {
  return request(app).post('/recovery-codes').set('Authorization', `Bearer ${token}`);
}

describe('adding a factor after the first one in the same sign-in', () => {
  it('lets a new user generate recovery codes right after their first passkey', async () => {
    const { user, token } = await signedInMinuteAgo();
    await addPasskey(user.id);

    const res = await generateRecoveryCodes(token);

    expect(res.status, JSON.stringify(res.body)).toBe(201);
  });

  it('does the same right after their first authenticator app', async () => {
    const { user, token } = await signedInMinuteAgo();
    await TotpCredential.create({
      userId: user.id,
      secretCiphertext: 'c',
      secretIv: 'i',
      secretTag: 't',
      issuer: 'Seamless',
      accountName: user.email,
      enabled: true,
      verifiedAt: new Date(),
    } as never);

    const res = await generateRecoveryCodes(token);

    expect(res.status, JSON.stringify(res.body)).toBe(201);
  });

  it('still needs a step-up once a factor predates the sign-in', async () => {
    const { user, token } = await signedInMinuteAgo();
    await addPasskey(user.id);
    await backdatePasskeys(user.id);

    const res = await generateRecoveryCodes(token);

    expect(res.status).toBe(403);
    expect(res.body.error).toBe('step_up_required');
  });
});
