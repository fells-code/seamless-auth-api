import express, { Application, NextFunction, Request, Response } from 'express';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';

// tests/setup/mocks.ts replaces the limiters with pass-throughs for the whole suite.
vi.unmock('../../../src/middleware/rateLimit');

import { getSystemConfig } from '../../../src/config/getSystemConfig.js';

type IdentityLimiter = (req: Request, res: Response, next: NextFunction) => unknown;

/**
 * Mounts one identity limiter behind a stand-in for bearer auth, which is what sets the
 * user and the attempt on a real ephemeral route before route middleware runs.
 */
async function appWith(
  name:
    | 'otpIdentityLimiter'
    | 'magicLinkEmailLimiter'
    | 'magicLinkCheckLimiter'
    | 'webauthnLoginIdentityLimiter'
    | 'webauthnLoginIpLimiter',
) {
  vi.resetModules();
  const limiters = await import('../../../src/middleware/rateLimit.js');
  const limiter = limiters[name] as IdentityLimiter;
  const app = express();

  app.post(
    '/flow',
    (req, _res, next) => {
      Object.assign(req, {
        user: {
          id: `user-${req.get('x-test-email')}`,
          email: req.get('x-test-email'),
          phone: null,
        },
      });
      const attempt = req.get('x-test-attempt');
      if (attempt) Object.assign(req, { attemptId: attempt });
      next();
    },
    limiter,
    (_req, res) => {
      res.status(200).json({ ok: true });
    },
  );

  return app as Application;
}

function send(app: Application, email: string, attempt?: string) {
  const call = request(app).post('/flow').set('x-test-email', email);
  return attempt ? call.set('x-test-attempt', attempt) : call;
}

async function status(app: Application, email: string, attempt?: string) {
  return (await send(app, email, attempt)).status;
}

beforeEach(() => {
  vi.clearAllMocks();
  (getSystemConfig as ReturnType<typeof vi.fn>).mockResolvedValue({});
});

describe.each(['otpIdentityLimiter', 'magicLinkEmailLimiter'] as const)('%s', (name) => {
  it('refuses an attempt past perIdentity', async () => {
    const app = await appWith(name);

    for (let i = 0; i < 5; i++) {
      expect(await status(app, 'owner@example.com', 'attempt-a')).toBe(200);
    }

    expect(await status(app, 'owner@example.com', 'attempt-a')).toBe(429);
  });

  it('leaves another attempt for the same address its own allowance', async () => {
    const app = await appWith(name);

    for (let i = 0; i < 6; i++) {
      await send(app, 'owner@example.com', 'stranger');
    }

    expect(await status(app, 'owner@example.com', 'owner')).toBe(200);
  });

  it('caps every attempt for one address together at four times perIdentity', async () => {
    const app = await appWith(name);

    for (let attempt = 0; attempt < 4; attempt++) {
      for (let i = 0; i < 5; i++) {
        expect(await status(app, 'owner@example.com', `attempt-${attempt}`)).toBe(200);
      }
    }

    expect(await status(app, 'owner@example.com', 'attempt-new')).toBe(429);
    expect(await status(app, 'other@example.com', 'attempt-new')).toBe(200);
  });

  it('reads perIdentity from flow_rate_limits', async () => {
    (getSystemConfig as ReturnType<typeof vi.fn>).mockResolvedValue({
      flow_rate_limits: {
        windowSeconds: 900,
        otp: { perIp: 10, perIdentity: 1 },
        magicLink: { perIp: 20, perIdentity: 1 },
        oauth: { perIp: 30, perProvider: 10 },
      },
    });
    const app = await appWith(name);

    expect(await status(app, 'owner@example.com', 'a')).toBe(200);
    expect(await status(app, 'owner@example.com', 'a')).toBe(429);
    for (const attempt of ['b', 'c', 'd']) {
      expect(await status(app, 'owner@example.com', attempt)).toBe(200);
    }
    expect(await status(app, 'owner@example.com', 'e')).toBe(429);
  });

  it('scopes a request without an attempt to the requester address', async () => {
    const app = await appWith(name);

    for (let i = 0; i < 5; i++) {
      expect(await status(app, 'owner@example.com')).toBe(200);
    }

    expect(await status(app, 'owner@example.com')).toBe(429);
    expect(await status(app, 'owner@example.com', 'owner')).toBe(200);
  });
});

// Fixed per-attempt allowances, not flow_rate_limits keys: a new key there needs a types release.
describe.each([
  ['magicLinkCheckLimiter', 300],
  ['webauthnLoginIdentityLimiter', 10],
] as const)('%s', (name, perAttempt) => {
  it('refuses an attempt past its allowance and leaves another attempt its own', async () => {
    const app = await appWith(name);

    for (let i = 0; i < perAttempt; i++) {
      expect(await status(app, 'owner@example.com', 'attempt-a')).toBe(200);
    }

    expect(await status(app, 'owner@example.com', 'attempt-a')).toBe(429);
    expect(await status(app, 'owner@example.com', 'attempt-b')).toBe(200);
  });

  // A pre-auth token comes from an address alone, so a cap across an account's attempts is
  // one a stranger can spend to keep the owner from signing in.
  it("leaves the owner's attempt untouched however many attempts a stranger spends", async () => {
    const app = await appWith(name);

    for (let attempt = 0; attempt < 5; attempt++) {
      for (let i = 0; i <= perAttempt; i++) {
        await send(app, 'owner@example.com', `stranger-${attempt}`);
      }
    }

    expect(await status(app, 'owner@example.com', 'owner')).toBe(200);
  });

  it('falls back to the requester address without a subject or attempt', async () => {
    vi.resetModules();
    const limiters = await import('../../../src/middleware/rateLimit.js');
    const app = express();
    app.post('/flow', limiters[name] as IdentityLimiter, (_req, res) => {
      res.status(200).json({ ok: true });
    });

    for (let i = 0; i < perAttempt; i++) {
      await request(app).post('/flow');
    }

    expect((await request(app).post('/flow')).status).toBe(429);
  });
});

describe('webauthnLoginIpLimiter', () => {
  it('caps one address across subjects at a multiple of the OTP per-address limit', async () => {
    (getSystemConfig as ReturnType<typeof vi.fn>).mockResolvedValue({
      flow_rate_limits: {
        windowSeconds: 900,
        otp: { perIp: 2, perIdentity: 5 },
        magicLink: { perIp: 20, perIdentity: 5 },
        oauth: { perIp: 30, perProvider: 10 },
      },
    });
    const app = await appWith('webauthnLoginIpLimiter');

    for (let i = 0; i < 20; i++) {
      expect(await status(app, `user-${i}@example.com`, `attempt-${i}`)).toBe(200);
    }

    expect(await status(app, 'another@example.com', 'attempt-x')).toBe(429);
  });
});

describe('otpPhoneTargetLimiter', () => {
  async function phoneApp() {
    vi.resetModules();
    const { otpPhoneTargetLimiter } = await import('../../../src/middleware/rateLimit.js');
    const app = express();
    app.use(express.json());
    app.post('/phone', otpPhoneTargetLimiter as IdentityLimiter, (_req, res) => {
      res.status(200).json({ ok: true });
    });
    return app as Application;
  }

  // Each account has its own allowance, so the number itself is what bounds codes sent to it.
  it('caps codes sent to one number however it is written, and leaves other numbers alone', async () => {
    const app = await phoneApp();

    for (let i = 0; i < 20; i++) {
      const phone = i % 2 ? '+14155552671' : '+1 (415) 555-2671';
      expect((await request(app).post('/phone').send({ phone })).status).toBe(200);
    }

    expect((await request(app).post('/phone').send({ phone: '+14155552671' })).status).toBe(429);
    expect((await request(app).post('/phone').send({ phone: '+14155552672' })).status).toBe(200);
  });

  it('falls back to the requester address without a usable number', async () => {
    const app = await phoneApp();

    for (let i = 0; i < 20; i++) {
      await request(app).post('/phone').send({ phone: 'not-a-phone' });
    }

    expect((await request(app).post('/phone').send({})).status).toBe(429);
  });
});
