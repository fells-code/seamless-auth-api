/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

export const BUSY_POLL_MS = 1000;
// Long enough that the pool drops its idle connections and a serverless database can scale
// down between ticks when nothing is configured to deliver to.
export const IDLE_POLL_MS = 30_000;

export interface DeliveryPoller {
  /** Runs a tick at once, or right after the one in flight. */
  wake(): void;
  stop(): void;
}

/**
 * Runs `tick` after `BUSY_POLL_MS` when it reports work to watch for, after `IDLE_POLL_MS`
 * when it does not. Ticks never overlap.
 */
export function startDeliveryPoller(tick: () => Promise<boolean>): DeliveryPoller {
  let timer: ReturnType<typeof setTimeout> | null = null;
  let running = false;
  let wokenWhileRunning = false;
  let stopped = false;

  function schedule(delayMs: number) {
    if (stopped) return;
    timer = setTimeout(run, delayMs);
    timer.unref();
  }

  function run() {
    timer = null;
    running = true;
    void tick()
      .catch(() => false)
      .then((busy) => {
        running = false;
        const woken = wokenWhileRunning;
        wokenWhileRunning = false;
        schedule(woken ? 0 : busy ? BUSY_POLL_MS : IDLE_POLL_MS);
      });
  }

  schedule(BUSY_POLL_MS);

  return {
    wake() {
      if (stopped) return;
      if (running) {
        wokenWhileRunning = true;
        return;
      }
      if (timer) clearTimeout(timer);
      schedule(0);
    },
    stop() {
      stopped = true;
      if (timer) clearTimeout(timer);
      timer = null;
    },
  };
}
