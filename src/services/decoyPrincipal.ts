/*
 * Copyright © 2026 Fells Code, LLC
 * Licensed under the Apache License, Version 2.0
 * See LICENSE file in the project root for full license information
 */

import { createHmac, timingSafeEqual } from 'crypto';

import { authSecret } from '../config/authSecrets.js';
import { User } from '../models/users.js';

/**
 * A decoy is the pre-auth principal `/login` hands back for an identifier that has no
 * usable account, so that the first response no longer separates "this account exists
 * and can sign in" from everything else.
 *
 * Everything about a decoy derives from one HMAC over the identifier, which buys three
 * properties the design needs:
 *
 * - **Stable.** The same unknown identifier yields the same subject on every attempt.
 *   A real identifier resolves to the same row every time, so a decoy that rerolled its
 *   subject would be the oracle all over again, one request later.
 * - **Unguessable.** The key never leaves the server, so a caller cannot tell a decoy
 *   subject from a real user id by inspecting it, and cannot mint one.
 * - **Stateless.** No decoy is stored to be looked up later. Probing an endpoint that
 *   answers for unknown identifiers must not let a caller fill a table, so everything a
 *   continuation needs is recomputed from the subject in the token.
 *
 * A decoy is recognised on the way back in by its subject not resolving to a user row,
 * not by a claim. A `decoy` claim would be readable by anyone who base64-decodes the
 * token, which is the whole point given away.
 */

const DECOY_SUBJECT_INFO = 'seamless-auth/decoy-subject';
const DECOY_EMAIL_INFO = 'seamless-auth/decoy-email';
const DECOY_PHONE_INFO = 'seamless-auth/decoy-phone';
const DECOY_CREDENTIAL_INFO = 'seamless-auth/decoy-credential';
const DECOY_SHAPE_INFO = 'seamless-auth/decoy-shape';
const DECOY_REGISTRATION_SEED_INFO = 'seamless-auth/decoy-registration-seed';
const DECOY_REGISTRATION_TAG_INFO = 'seamless-auth/decoy-registration-tag';
const LOOKUP_REF_INFO = 'seamless-auth/lookup-ref';

/** A decoy subject derived from a guessable key is not a decoy, so production requires one. */
function decoySecret() {
  return authSecret('DECOY_SUBJECT_SECRET');
}

function derive(info: string, value: string) {
  return createHmac('sha256', decoySecret()).update(`${info}:${value}`).digest();
}

/**
 * Formats 16 derived bytes as a v4 UUID. The version and variant nibbles are forced so
 * the result is indistinguishable from the `UUIDV4` the users table generates; a decoy
 * subject that failed a UUID version check would announce itself.
 */
function formatAsUuidV4(bytes: Buffer) {
  const uuid = Buffer.from(bytes.subarray(0, 16));

  uuid[6] = (uuid[6] & 0x0f) | 0x40;
  uuid[8] = (uuid[8] & 0x3f) | 0x80;

  const hex = uuid.toString('hex');

  return [
    hex.slice(0, 8),
    hex.slice(8, 12),
    hex.slice(12, 16),
    hex.slice(16, 20),
    hex.slice(20, 32),
  ].join('-');
}

export type DecoyIdentifierType = 'email' | 'phone';

/** The `login_failed` reason a decoy records when no account holds the identifier. */
export const DECOY_NO_USER_REASON = 'No user found for identifier';

/**
 * A keyed digest of an identifier, recorded on a decoy `/login` and on `user_created` so
 * the security feed can tell a lookup of an address that was then registered from one
 * that never was. Keyed, so the audit trail and its exports do not carry a hash anyone
 * can test addresses against.
 */
export function lookupRefFor(identifier: string, identifierType: DecoyIdentifierType) {
  return derive(LOOKUP_REF_INFO, `${identifierType}:${identifier.toLowerCase()}`)
    .subarray(0, 16)
    .toString('hex');
}

/**
 * The subject a given unknown identifier always maps to.
 *
 * The identifier is folded to the same normal form `/login` looks accounts up under, so
 * `Ada@Example.com` and `ada@example.com` cannot be distinguished by the subject they
 * produce, exactly as they cannot for a real account.
 */
export function decoySubjectFor(identifier: string, identifierType: DecoyIdentifierType) {
  return formatAsUuidV4(
    derive(DECOY_SUBJECT_INFO, `${identifierType}:${identifier.toLowerCase()}`),
  );
}

/** Bytes 9 to 15 of a registration decoy subject; the version and variant bits are before it. */
const REGISTRATION_TAG_OFFSET = 9;

function registrationTagFor(seed: Buffer) {
  return derive(DECOY_REGISTRATION_TAG_INFO, seed.toString('hex')).subarray(
    0,
    16 - REGISTRATION_TAG_OFFSET,
  );
}

/**
 * The subject `/registration/register` answers with for an address that already belongs
 * to a verified account, in place of that account's id.
 *
 * Stable per address, as a real account's id is across repeated registrations, and
 * distinct from the subject `/login` derives, so the two cannot be matched against each
 * other. Its tail is a keyed tag over its head, which is how a continuation recognises it
 * as a registration decoy and answers as an unverified sign-up would, from the subject
 * alone. Without the key the tag reads as the random bytes it replaces.
 */
export function registrationDecoySubjectFor(email: string) {
  const bytes = Buffer.from(
    derive(DECOY_REGISTRATION_SEED_INFO, email.toLowerCase()).subarray(0, 16),
  );

  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  registrationTagFor(bytes.subarray(0, REGISTRATION_TAG_OFFSET)).copy(
    bytes,
    REGISTRATION_TAG_OFFSET,
  );

  return formatAsUuidV4(bytes);
}

export function isRegistrationDecoySubject(subject: string) {
  const hex = subject.replace(/-/g, '');

  if (!/^[0-9a-f]{32}$/i.test(hex)) return false;

  const bytes = Buffer.from(hex, 'hex');

  return timingSafeEqual(
    registrationTagFor(bytes.subarray(0, REGISTRATION_TAG_OFFSET)),
    bytes.subarray(REGISTRATION_TAG_OFFSET),
  );
}

/**
 * A decoy carries a synthetic email and phone because the identity-keyed rate limiters
 * read `req.user.email` and `req.user.phone`. Left undefined they would fall back to an
 * IP bucket, so every unknown identifier probed from one address would share a counter
 * while every real one got its own, which is a working oracle built out of 429s.
 *
 * These are derived from the subject rather than carried from the identifier, so a
 * continuation request reconstructs them from the token alone.
 */
function decoyEmailFor(subject: string) {
  return `${derive(DECOY_EMAIL_INFO, subject).toString('hex').slice(0, 24)}@example.invalid`;
}

function decoyPhoneFor(subject: string) {
  const digits = derive(DECOY_PHONE_INFO, subject).readUInt32BE(0) % 10_000_000;

  return `+1555${digits.toString().padStart(7, '0')}`;
}

/**
 * A credential id for the fabricated allow-list a decoy's WebAuthn challenge offers.
 * Base64url of 32 bytes, matching what a real credential id looks like on the wire.
 */
export function decoyCredentialIdFor(subject: string) {
  return derive(DECOY_CREDENTIAL_INFO, subject).toString('base64url');
}

/**
 * The stand-in `req.user` a decoy request carries.
 *
 * It is shaped like a `User` so that middleware reading `req.user.email` keeps working,
 * but it is a plain object and not a model instance: nothing on it can be saved. The
 * invariant that makes that safe is enforced in `defineRoute`, which routes a decoy
 * request to the route's decoy responder and never to the real handler. A route that
 * requires an ephemeral token and declares no decoy responder throws at registration,
 * which `tests/unit/lib/defineRouteDecoy.spec.ts` covers.
 */
export interface DecoyPrincipal {
  id: string;
  email: string;
  phone: string | null;
  roles: string[];
  /** False only for a registration decoy, which stands in for an unclaimed sign-up. */
  verified: boolean;
  emailVerified: boolean;
  phoneVerified: boolean;
  revoked: false;
  /**
   * Whether this decoy "has" a passkey, for the purpose of the method list `/login`
   * offers.
   *
   * Not always true, which is the point. `loginMethods` is filtered by what an account
   * can actually do, so a decoy that always claimed the full set would make any narrower
   * set proof that a real account exists: an account with no passkey is offered
   * `magic_link` and `email_otp` and nothing else, and no decoy would ever answer that
   * way. Deriving the shape from the subject means a narrow list is equally likely to be
   * a decoy, so one probe settles nothing.
   *
   * It is derived rather than random so the same identifier answers the same way every
   * time, for the same reason the subject is.
   */
  hasPasskey: boolean;
  /**
   * Whether the decoy's fabricated credential is PRF-capable. `/webauthn/login/start`
   * filters a real account's credentials by this and answers 401 when none survive, so a
   * decoy that was always capable would answer 200 where a real account answers 401.
   */
  prfCapable: boolean;
  /** Transports for the fabricated credential. A real one carries them; an offer without
   * them is its own tell. */
  transports: ('internal' | 'hybrid' | 'usb' | 'nfc' | 'ble')[];
}

/** One bit of the subject's derived shape, stable for the life of the identifier. */
function decoyShapeBit(subject: string, index: number) {
  return (derive(DECOY_SHAPE_INFO, subject)[index] & 1) === 1;
}

export function decoyPrincipalForSubject(subject: string): DecoyPrincipal {
  const hasPhone = decoyShapeBit(subject, 1);
  const claimed = !isRegistrationDecoySubject(subject);

  return {
    id: subject,
    email: decoyEmailFor(subject),
    // Null for some decoys so that an account with no phone, which is offered no
    // phone_otp, is not distinguishable from a decoy on that basis either.
    phone: hasPhone ? decoyPhoneFor(subject) : null,
    roles: [],
    verified: claimed,
    emailVerified: claimed,
    phoneVerified: claimed,
    revoked: false,
    // A sign-up cannot hold a passkey before it is claimed.
    hasPasskey: claimed && decoyShapeBit(subject, 0),
    prfCapable: decoyShapeBit(subject, 2),
    transports: decoyShapeBit(subject, 3) ? ['internal', 'hybrid'] : ['usb', 'nfc'],
  };
}

/**
 * Widens a decoy to the `User` the request types promise. Deliberately the only place
 * that cast happens, so grepping for it finds every route into the fiction.
 */
export function decoyPrincipalAsUser(principal: DecoyPrincipal) {
  return principal as unknown as User;
}
