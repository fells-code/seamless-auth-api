import express, { Application, RequestHandler } from 'express';
import request from 'supertest';
import { beforeEach, describe, expect, it, vi } from 'vitest';

import { getSystemConfig } from '../../../src/config/getSystemConfig.js';
import { TOO_MANY_REQUESTS_BODY } from '../../../src/middleware/tooManyRequests.js';
import { buildSystemConfig } from '../../factories/systemConfigFactory';
import {
  mintInternalServiceToken,
  mintOidcEdgeServiceToken,
} from '../../factories/serviceTokenFactory';

type LimiterName = 'oidcSignLimiters' | 'oidcEventLimiters' | 'oidcPayloadWriteLimiters';

const PER_CLIENT = {
  oidcSignLimiters: 600,
  oidcEventLimiters: 600,
  oidcPayloadWriteLimiters: 1200,
};

let edgeToken: string;

/** The `/oidc/*` pipeline for one limiter set, with fresh counters for each test. */
async function appWith(name: LimiterName): Promise<Application> {
  vi.resetModules();
  const { applyTrustedClientContext } =
    await import('../../../src/middleware/trustedClientContext.js');
  const guard = await import('../../../src/middleware/requireOidcEdge.js');
  const limiters = guard[name] as RequestHandler[];
  edgeToken = await mintOidcEdgeServiceToken();

  const app = express();
  app.use(applyTrustedClientContext);
  app.put('/oidc/payloads/:model/:id', guard.requireOidcEdge, ...limiters, (_req, res) => {
    res.status(200).json({ ok: true });
  });
  return app;
}

function call(app: Application, options: { clientIp?: string; token?: string; model?: string }) {
  const req = request(app).put(`/oidc/payloads/${options.model ?? 'Interaction'}/abc`);
  if (options.token) req.set('x-seamless-service-token', options.token);
  if (options.clientIp) req.set('x-seamless-client-ip', options.clientIp);
  return req;
}

async function spend(app: Application, count: number, clientIp?: string) {
  for (let i = 0; i < count; i += 1) {
    const res = await call(app, { token: edgeToken, ...(clientIp ? { clientIp } : {}) });
    expect(res.status).toBe(200);
  }
}

beforeEach(() => {
  vi.mocked(getSystemConfig).mockResolvedValue(
    buildSystemConfig({ oidc_provider_enabled: true, oidc_issuer: 'https://login.example.com' }),
  );
});

describe.each(Object.keys(PER_CLIENT) as LimiterName[])('%s', (name) => {
  it('refuses one end client past its share and leaves the rest alone', async () => {
    const app = await appWith(name);
    await spend(app, PER_CLIENT[name], '203.0.113.7');

    const refused = await call(app, { token: edgeToken, clientIp: '203.0.113.7' });
    expect(refused.status).toBe(429);
    expect(refused.body).toEqual(TOO_MANY_REQUESTS_BODY);

    const other = await call(app, { token: edgeToken, clientIp: '198.51.100.9' });
    expect(other.status).toBe(200);
  });
});

describe('per-client keys', () => {
  it('falls back to the shared ceiling alone when the edge names no client', async () => {
    const app = await appWith('oidcSignLimiters');
    await spend(app, PER_CLIENT.oidcSignLimiters + 1);
  });

  it('counts one IPv6 /56 as one client', async () => {
    const app = await appWith('oidcSignLimiters');
    await spend(app, PER_CLIENT.oidcSignLimiters, '2001:db8:0:ff00::1');

    const sameSubnet = await call(app, { token: edgeToken, clientIp: '2001:db8:0:ff42::9' });
    expect(sameSubnet.status).toBe(429);
  });

  it('keeps each model in its own bucket', async () => {
    const app = await appWith('oidcPayloadWriteLimiters');
    await spend(app, PER_CLIENT.oidcPayloadWriteLimiters, '203.0.113.7');

    const otherModel = await call(app, {
      token: edgeToken,
      clientIp: '203.0.113.7',
      model: 'Session',
    });
    expect(otherModel.status).toBe(200);
  });

  it('does not take the client address from a caller without the edge token', async () => {
    const app = await appWith('oidcSignLimiters');

    const anonymous = await call(app, { clientIp: '203.0.113.7' });
    expect(anonymous.status).toBe(401);

    const adapter = await call(app, {
      token: await mintInternalServiceToken(),
      clientIp: '203.0.113.7',
    });
    expect(adapter.status).toBe(401);
  });

  it('ignores a forwarded address the API does not trust', async () => {
    vi.resetModules();
    const { applyTrustedClientContext } =
      await import('../../../src/middleware/trustedClientContext.js');
    const { oidcSignLimiters } = await import('../../../src/middleware/requireOidcEdge.js');
    edgeToken = await mintOidcEdgeServiceToken();

    // The limiters alone, as if mounted without the guard: an address forwarded without a
    // valid token never becomes a per-client key, so it can neither pick nor spend a bucket.
    const app = express();
    app.use(applyTrustedClientContext);
    app.put('/oidc/payloads/:model/:id', ...oidcSignLimiters, (_req, res) => {
      res.status(200).json({ ok: true });
    });

    for (let i = 0; i < PER_CLIENT.oidcSignLimiters; i += 1) {
      expect((await call(app, { clientIp: '203.0.113.7', token: 'forged' })).status).toBe(200);
    }
    expect((await call(app, { clientIp: '203.0.113.7', token: edgeToken })).status).toBe(200);
  });
});
