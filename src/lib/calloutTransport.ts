/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import type { LookupAddress } from 'node:dns';
import { lookup } from 'node:dns/promises';
import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { BlockList, isIP, type LookupFunction } from 'node:net';

import type { CalloutFailure } from '@seamless-auth/types';

import { inList, neverReachable, nonPublic, unmapIPv4 } from './outboundAddress.js';

type EnvSource = Record<string, string | undefined>;

/**
 * Hosts on a private address that webhooks, login hooks and audit sinks may reach in production
 * (ADR 0005, D8). An env var, so it is the operator's call: nothing written through the API can
 * widen it. Kept apart from `OAUTH_PROVIDER_PRIVATE_HOSTS`, so allowing an internal hook service
 * does not also allow it as an identity provider.
 */
export const CALLOUT_PRIVATE_HOSTS_ENV = 'CALLOUT_PRIVATE_HOSTS';

// Multicast and broadcast never answer a request, and reaching them is only ever a probe.
const calloutNeverReachable = new BlockList();
calloutNeverReachable.addSubnet('224.0.0.0', 4, 'ipv4');
calloutNeverReachable.addAddress('255.255.255.255', 'ipv4');
calloutNeverReachable.addSubnet('ff00::', 8, 'ipv6');

export class CalloutError extends Error {
  readonly failure: CalloutFailure;

  constructor(failure: CalloutFailure, message: string) {
    super(message);
    this.name = 'CalloutError';
    this.failure = failure;
  }
}

function isProduction(env: EnvSource) {
  return env.NODE_ENV === 'production';
}

// A trailing dot names the same host (`auth.example.com.`), so it is dropped before any comparison.
function bare(hostname: string) {
  return hostname
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '')
    .toLowerCase();
}

function privateHostsAllowed(env: EnvSource) {
  return new Set(
    (env[CALLOUT_PRIVATE_HOSTS_ENV] ?? '')
      .split(',')
      .map((host) => bare(host.trim()))
      .filter(Boolean),
  );
}

function hostMayBePrivate(hostname: string, env: EnvSource) {
  return !isProduction(env) || privateHostsAllowed(env).has(bare(hostname));
}

function addressAllowed(address: string, hostAllowlisted: boolean) {
  return (
    !inList(neverReachable, address) &&
    !inList(calloutNeverReachable, address) &&
    (hostAllowlisted || !inList(nonPublic, address))
  );
}

function effectivePort(url: URL) {
  return Number(url.port) || (url.protocol === 'https:' ? 443 : 80);
}

function issuerTarget(env: EnvSource): { host: string; port: number } | null {
  try {
    if (!env.ISSUER) return null;
    const url = new URL(env.ISSUER);
    return { host: bare(url.hostname), port: effectivePort(url) };
  } catch {
    return null;
  }
}

async function issuerAddresses(host: string): Promise<string[]> {
  if (isIP(unmapIPv4(host))) return [unmapIPv4(host)];
  try {
    return (await lookup(host, { all: true, verbatim: true })).map((entry) =>
      unmapIPv4(entry.address),
    );
  } catch {
    return [];
  }
}

const loopback = new BlockList();
loopback.addSubnet('127.0.0.0', 8, 'ipv4');
loopback.addAddress('::1', 'ipv6');

function listenPort(env: EnvSource) {
  return Number(env.PORT) || 5312;
}

/**
 * Whether connecting to these addresses would reach the API itself, under another name than
 * `ISSUER`'s: loopback on the port this process listens on, or a private or loopback address
 * `ISSUER` resolves to, on its port (any port when none is given). Loopback counts as one
 * address, since this process answers on all of it. Public addresses are not compared: they are
 * shared by unrelated sites behind the same edge network or load balancer, so a match says nothing.
 */
async function reachesIssuer(addresses: string[], port: number | undefined, env: EnvSource) {
  const internal = addresses.filter((address) => inList(nonPublic, address));
  if (internal.length === 0) return false;

  const onLoopback = internal.some((address) => inList(loopback, address));
  if (onLoopback && port === listenPort(env)) return true;

  const issuer = issuerTarget(env);
  if (!issuer || (port !== undefined && port !== issuer.port)) return false;

  const own = new BlockList();
  let issuerOnLoopback = false;
  for (const address of await issuerAddresses(issuer.host)) {
    own.addAddress(address, isIP(address) === 4 ? 'ipv4' : 'ipv6');
    issuerOnLoopback ||= inList(loopback, address);
  }
  return (onLoopback && issuerOnLoopback) || internal.some((address) => inList(own, address));
}

const POINTS_AT_THIS_SERVER = 'must not point at this server';

/** Whether a host may be the target of a callout, before any DNS. */
export function calloutHostProblem(hostname: string, env: EnvSource = process.env): string | null {
  const host = bare(hostname);

  if (!host) return 'has no host';
  if (host === issuerTarget(env)?.host) return POINTS_AT_THIS_SERVER;

  if (isIP(unmapIPv4(host)) && !addressAllowed(host, hostMayBePrivate(host, env))) {
    return isProduction(env) &&
      !inList(neverReachable, host) &&
      !inList(calloutNeverReachable, host)
      ? `points at a non-public address; list the host in ${CALLOUT_PRIVATE_HOSTS_ENV} to allow it`
      : 'points at an address that is never reachable';
  }

  return null;
}

/**
 * What is wrong with a callout URL, for the API to refuse it when written. The same checks run
 * again at connect time, where DNS is also checked.
 */
export function calloutUrlProblem(value: string, env: EnvSource = process.env): string | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return 'is not a valid URL';
  }

  if (url.protocol !== 'https:' && url.protocol !== 'http:') return 'must use https';
  if (isProduction(env) && url.protocol !== 'https:') return 'must use https';
  if (url.username || url.password) return 'must not carry a username or password';

  return calloutHostProblem(url.hostname, env);
}

type LookupCallback = (
  error: Error | null,
  address: string | LookupAddress[],
  family?: number,
) => void;

/**
 * DNS for the callout's own socket, so the addresses checked are the ones connected to and a
 * name cannot answer one way for a check and another for the connection. Every address a name
 * resolves to must be allowed, not just the first.
 */
export function calloutLookup(env: EnvSource = process.env, port?: number): LookupFunction {
  const guarded = (
    hostname: string,
    options: { family?: number | string; all?: boolean },
    callback: LookupCallback,
  ) => {
    const family =
      options.family === 6 || options.family === 'IPv6'
        ? 6
        : options.family === 4 || options.family === 'IPv4'
          ? 4
          : 0;

    const checked = async () => {
      const addresses = await lookup(hostname, { all: true, verbatim: true, family });
      const allowed = hostMayBePrivate(hostname, env);
      if (
        addresses.length === 0 ||
        addresses.some((entry) => !addressAllowed(entry.address, allowed))
      ) {
        throw new CalloutError('refused', `${hostname} resolves to a refused address`);
      }
      if (
        await reachesIssuer(
          addresses.map((entry) => entry.address),
          port,
          env,
        )
      ) {
        throw new CalloutError('refused', `Callout ${POINTS_AT_THIS_SERVER}`);
      }
      return addresses;
    };

    checked().then(
      (addresses) => {
        if (options.all) {
          callback(null, addresses);
        } else {
          callback(null, addresses[0].address, addresses[0].family);
        }
      },
      (error: Error) => callback(error, []),
    );
  };

  return guarded as unknown as LookupFunction;
}

/**
 * The connect-time issuer check for a host given as an address, which never goes through
 * `calloutLookup`.
 */
export async function assertCalloutAddress(
  hostname: string,
  port: number,
  env: EnvSource = process.env,
): Promise<void> {
  const host = bare(hostname);
  if (isIP(unmapIPv4(host)) && (await reachesIssuer([host], port, env))) {
    throw new CalloutError('refused', `Callout ${POINTS_AT_THIS_SERVER}`);
  }
}

/** Throws a `refused` CalloutError for a URL no callout may reach. */
export function assertCalloutDestination(target: string, env: EnvSource = process.env): URL {
  const problem = calloutUrlProblem(target, env);
  if (problem) throw new CalloutError('refused', `Callout URL ${problem}`);
  return new URL(target);
}

export type CalloutRequest = {
  method?: 'GET' | 'POST';
  headers?: Record<string, string>;
  body?: string;
  timeoutMs: number;
  maxResponseBytes: number;
};

export type CalloutResponse = {
  status: number;
  headers: Record<string, string | string[] | undefined>;
  body: Buffer;
};

const USER_AGENT = 'seamless-auth-api';

/**
 * One HTTP request to an adopter-supplied URL. Redirects are not followed: a 3xx comes back as a
 * response, and the caller treats it as a failure, since following it would carry a signed body
 * to a host that was never checked.
 */
export async function calloutRequest(
  target: string,
  { method = 'POST', headers = {}, body, timeoutMs, maxResponseBytes }: CalloutRequest,
  env: EnvSource = process.env,
): Promise<CalloutResponse> {
  const url = assertCalloutDestination(target, env);
  const port = effectivePort(url);
  await assertCalloutAddress(url.hostname, port, env);

  const send = url.protocol === 'https:' ? httpsRequest : httpRequest;
  const outgoing: Record<string, string> = { 'user-agent': USER_AGENT, ...headers };
  if (body !== undefined) outgoing['content-length'] = String(Buffer.byteLength(body));

  return new Promise((resolve, reject) => {
    let settled = false;
    const fail = (error: CalloutError) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      request.destroy();
      reject(error);
    };

    const request = send(
      url,
      // Node's global agent pools sockets by destination, not by the lookup that checked them,
      // so a socket another policy opened could be reused without this request's checks.
      { method, headers: outgoing, lookup: calloutLookup(env, port), agent: false },
      (response) => {
        const chunks: Buffer[] = [];
        let size = 0;

        response.on('data', (chunk: Buffer) => {
          size += chunk.length;
          if (size > maxResponseBytes) {
            fail(new CalloutError('too_large', 'Callout response is too large'));
            return;
          }
          chunks.push(chunk);
        });
        response.on('error', () =>
          fail(new CalloutError('connection_failed', 'Callout response failed')),
        );
        response.on('end', () => {
          if (settled) return;
          settled = true;
          clearTimeout(timer);
          resolve({
            status: response.statusCode ?? 502,
            headers: response.headers,
            body: Buffer.concat(chunks),
          });
        });
      },
    );

    // A whole-request deadline rather than a socket idle timeout, so a destination that
    // trickles a byte at a time cannot hold a sign-in open.
    const timer = setTimeout(
      () => fail(new CalloutError('timed_out', 'Callout timed out')),
      timeoutMs,
    );
    timer.unref();

    request.on('error', (error: Error) =>
      fail(
        error instanceof CalloutError
          ? error
          : new CalloutError('connection_failed', 'Callout connection failed'),
      ),
    );

    request.end(body);
  });
}
