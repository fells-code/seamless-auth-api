import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  BUSY_POLL_MS,
  IDLE_POLL_MS,
  startDeliveryPoller,
} from '../../../src/lib/deliveryPoller.js';

beforeEach(() => {
  vi.useFakeTimers();
});

afterEach(() => {
  vi.useRealTimers();
});

describe('startDeliveryPoller', () => {
  it('polls each second while busy and every 30 seconds while idle', async () => {
    let busy = true;
    const tick = vi.fn(async () => busy);
    const poller = startDeliveryPoller(tick);

    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS);
    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS);
    expect(tick).toHaveBeenCalledTimes(2);

    busy = false;
    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS);
    expect(tick).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(IDLE_POLL_MS - 1);
    expect(tick).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(1);
    expect(tick).toHaveBeenCalledTimes(4);

    poller.stop();
  });

  it('never overlaps ticks', async () => {
    let release: () => void = () => {};
    const tick = vi.fn(() => new Promise<boolean>((done) => (release = () => done(true))));
    const poller = startDeliveryPoller(tick);

    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS * 5);
    expect(tick).toHaveBeenCalledTimes(1);

    release();
    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS);
    expect(tick).toHaveBeenCalledTimes(2);

    poller.stop();
  });

  it('runs at once when woken while idle', async () => {
    const tick = vi.fn(async () => false);
    const poller = startDeliveryPoller(tick);
    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS);
    expect(tick).toHaveBeenCalledTimes(1);

    poller.wake();
    await vi.advanceTimersByTimeAsync(0);
    expect(tick).toHaveBeenCalledTimes(2);

    poller.stop();
  });

  it('runs again right after the tick in flight when woken during it', async () => {
    let release: () => void = () => {};
    const tick = vi.fn(() => new Promise<boolean>((done) => (release = () => done(false))));
    const poller = startDeliveryPoller(tick);
    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS);

    poller.wake();
    release();
    await vi.advanceTimersByTimeAsync(0);
    expect(tick).toHaveBeenCalledTimes(2);

    poller.stop();
  });

  it('treats a rejected tick as idle', async () => {
    const tick = vi.fn(async () => {
      throw new Error('database down');
    });
    const poller = startDeliveryPoller(tick);

    await vi.advanceTimersByTimeAsync(BUSY_POLL_MS + IDLE_POLL_MS - 1);
    expect(tick).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(1);
    expect(tick).toHaveBeenCalledTimes(2);

    poller.stop();
  });

  it('stops for good, and ignores a wake after stopping', async () => {
    const tick = vi.fn(async () => true);
    const poller = startDeliveryPoller(tick);

    poller.stop();
    poller.wake();
    await vi.advanceTimersByTimeAsync(IDLE_POLL_MS * 2);
    expect(tick).not.toHaveBeenCalled();
  });
});
