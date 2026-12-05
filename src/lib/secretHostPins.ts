/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import getLogger from '../utils/logger.js';

const logger = getLogger('secretHostPins');

type EnvSource = Record<string, string | undefined>;

/**
 * Configuration names the env var a secret lives in, and the host it is sent to, so
 * `admin:write` alone could send any such secret to a host of its choosing. `<NAME>_HOSTS` lets
 * the operator pin the secret to the hosts it belongs to. It is an env var, and no name a secret
 * may have ends in `_HOSTS`, so nothing written through the API can set or name it.
 */
export function secretHostsEnv(secretEnv: string) {
  return `${secretEnv}_HOSTS`;
}

function normalise(host: string) {
  return host
    .trim()
    .replace(/^\[|\]$/g, '')
    .replace(/\.$/, '')
    .toLowerCase();
}

// A pin that is set but lists no host, such as " , ", pins the secret to nothing rather than
// leaving it unpinned, so an operator's typo does not open it to every host.
function pinnedHosts(secretEnv: string, env: EnvSource): Set<string> | null {
  const value = env[secretHostsEnv(secretEnv)] ?? '';
  if (!value.trim()) return null;
  return new Set(value.split(',').map(normalise).filter(Boolean));
}

/** Why `secretEnv` may not be sent to `host`, or null when it may. */
export function secretHostProblem(secretEnv: string, host: string, env: EnvSource = process.env) {
  const pinned = pinnedHosts(secretEnv, env);
  if (!pinned || pinned.has(normalise(host))) return null;
  return `${secretEnv} may only be sent to the hosts in ${secretHostsEnv(secretEnv)}`;
}

const warned = new Set<string>();

/**
 * `secretHostProblem` for the moment a secret is about to be sent. An unpinned secret is still
 * sent; production warns once per name.
 */
export function checkSecretHost(secretEnv: string, host: string, env: EnvSource = process.env) {
  if (!pinnedHosts(secretEnv, env) && env.NODE_ENV === 'production' && !warned.has(secretEnv)) {
    warned.add(secretEnv);
    logger.warn(
      `${secretEnv} is not pinned to a host. Set ${secretHostsEnv(secretEnv)} to the hosts it may be sent to.`,
    );
  }
  return secretHostProblem(secretEnv, host, env);
}
