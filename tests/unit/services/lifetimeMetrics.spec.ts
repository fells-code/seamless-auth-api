import { beforeEach, describe, expect, it, vi } from 'vitest';

import { getSequelize } from '../../../src/models/index.js';
import { getLifetimeMetrics } from '../../../src/services/lifetimeMetrics.js';

vi.mock('../../../src/models/index.js', () => ({
  getSequelize: vi.fn(),
}));

const query = vi.fn();

beforeEach(() => {
  query.mockReset();
  vi.mocked(getSequelize).mockReturnValue({ query } as never);
});

describe('getLifetimeMetrics', () => {
  it('sums the counters into the dashboard figures, with bigint totals as strings', async () => {
    query.mockResolvedValue([
      { counter: 'users_created', total: '40', since: new Date('2026-02-01T00:00:00Z') },
      {
        counter: 'event:webauthn_login_success',
        total: '60',
        since: new Date('2026-01-15T00:00:00Z'),
      },
      { counter: 'event:verify_otp_success', total: '20', since: new Date('2026-03-01T00:00:00Z') },
      { counter: 'event:verify_otp_failed', total: '20', since: new Date('2026-03-01T00:00:00Z') },
      { counter: 'event:otp_success', total: '25', since: new Date('2026-03-01T00:00:00Z') },
      { counter: 'event:login_success', total: '5', since: new Date('2026-01-20T00:00:00Z') },
    ]);

    await expect(getLifetimeMetrics()).resolves.toEqual({
      countedSince: '2026-01-15T00:00:00.000Z',
      usersCreated: 40,
      loginSuccess: 80,
      loginFailed: 20,
      successRate: 0.8,
      otpUsage: 25,
      passkeyUsage: 60,
      events: 130,
    });
  });

  it('answers zeros and no start date before anything has been counted', async () => {
    query.mockResolvedValue([]);

    await expect(getLifetimeMetrics()).resolves.toEqual({
      countedSince: null,
      usersCreated: 0,
      loginSuccess: 0,
      loginFailed: 0,
      successRate: 0,
      otpUsage: 0,
      passkeyUsage: 0,
      events: 0,
    });
  });
});
