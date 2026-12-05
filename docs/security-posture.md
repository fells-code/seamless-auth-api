# Security Posture

Decisions that are deliberate tradeoffs rather than open bugs. Each one states what the server
does, why, and what would change it. If you are looking for how to configure the server, see
[configuration.md](./configuration.md); for operational hardening, see
[production-operations.md](./production-operations.md).

## User enumeration on `/login`

**Posture: closed.** `POST /login` answers the same way for an identifier that has an
account and one that does not, and every endpoint that accepts the resulting pre-auth
token answers the same way for both.

An identifier with no usable account gets `200` with a **decoy** pre-auth token: a real,
signed ephemeral token over a subject that belongs to nobody. The four cases that used to
answer `401` all take this path:

- an identifier that matches no account,
- an account that exists but is not verified,
- an account with no permitted continuation method under the current login policy,
- an account whose identifier differs only in case or phone formatting.

The reason is still recorded in the `login_failed` auth event metadata, now with
`decoy: true`, so operators keep the detail that the caller no longer gets.

### Why the decoy has to survive the next request

Returning `200` for an unknown identifier is worth nothing on its own. If the next
request distinguished the decoy, the oracle would simply have moved one step later. All
fourteen endpoints that accept an ephemeral token therefore answer for a decoy the way
they answer for a real account:

| Endpoint group         | A decoy gets                                                    |
| ---------------------- | --------------------------------------------------------------- |
| OTP send (4)           | `200 { message: 'success', token }`, with nothing sent          |
| OTP verify (4)         | `401 { error: 'Not allowed' }`, the body a wrong code gets      |
| Magic link request (2) | `200`, the same "if an account exists" body a real request gets |
| Magic link poll        | `204`, the state a real account sits in until someone clicks    |
| WebAuthn login start   | An assertion challenge over a fabricated credential id          |
| WebAuthn login finish  | `401 { error: 'Authentication failed.' }`                       |
| TOTP login verify      | `401 { error: 'totp_verification_failed' }`                     |

Policy-dependent branches are reproduced rather than skipped. A deployment with
`email_otp` disabled answers `403 login_method_disabled` for every identifier, so a decoy
that returned success there would be the one that stood out.

The WebAuthn login case is worth calling out. A real account with no passkey answers
`401`, so a decoy with an empty allow-list would have been sorted into that bucket and
separated from every account that has one. It offers one fabricated credential instead.

### How a decoy is built

Everything derives from one HMAC over the normalised identifier, keyed with
`DECOY_SUBJECT_SECRET`. Production refuses to start without it, and it never falls back to
`SEAMLESS_SERVICE_TOKEN` (see [configuration](./configuration.md)). That gives three
properties:

- **Stable.** The same unknown identifier yields the same subject every time. A real
  identifier resolves to the same row every time, so a decoy that rerolled its subject
  would be an oracle by itself.
- **Unguessable.** The subject is a well-formed v4 UUID and cannot be told apart from a
  real user id, or minted, without the key.
- **Stateless.** No decoy is stored to be looked up later, and no responder writes a
  challenge, a magic link or an OTP. A decoy is issued for any identifier a stranger can
  type, so if probing one persisted a row, closing this would have opened a way to fill
  the disk instead. Auth events are still recorded, as they are for every request, so bulk
  probing stays visible to operators.

A decoy is recognised on the way back in by its subject not resolving to a user row.
There is deliberately no `decoy` claim: anyone can base64-decode a JWT, and a claim
saying which tokens are fake is the whole point given away.

The stand-in principal carries a synthetic email because the OTP and magic link rate
limiters key on `req.user.email`. Left empty they fall back to an IP bucket, so every
unknown identifier probed from one address would have shared a counter while every real
one got its own, which is a working oracle built out of `429`s.

### Why a decoy does not always claim everything

`loginMethods` is filtered by what an account can actually do: one with no passkey is not
offered `passkey`, and one with no phone is not offered `phone_otp`. A decoy that always
claimed the full permitted set would therefore make any narrower set proof that a real
account exists, which is the original oracle with extra steps.

So a decoy's shape is derived from its subject alongside everything else: about half have
a passkey and about half have a phone, stable per identifier. A narrow method list is
then as likely to be a decoy as a real account, and one probe settles nothing.

The shape has to be honoured downstream as well. A real account with no phone answers
`400` on `/otp/generate-login-phone-otp`, so a decoy shaped without one answers `400` there
too. Otherwise the shape that was hiding it becomes the thing that shows it.

`/otp/generate-phone-otp`, the registration send, answers `200` and sends nothing for an
account with no phone, as it does for a verified one. A sign-up's phone is whatever its
registrant submitted, and a decoy is rebuilt from its subject with no memory of that, so no
decoy shape could match a `400` there.

### Every rejection a real account can reach, a decoy reaches too

A decoy responder that only reproduces the success path is not finished. Any `400` a real
account can be made to answer is an oracle if a decoy answers `200` to the same request,
and the ones that matter are the ones a caller can trigger on purpose:

- `/magic-link?redirectUri=` pointing somewhere the magic link allowlist does not allow
  answers `400 Redirect URI is not allowed`. A caller picks that value, so this is one
  deliberately bad request away. The decoy responder runs the same `resolveMagicLinkUrl`
  validation.
- `/magic-link` with no identifiable device metadata answers `400 Invalid device data`,
  and omitting a `User-Agent` header is enough to get there. The decoy responder runs the
  same fingerprint check.

- `/webauthn/login/start` filters the account's credentials by the requested
  `credentialId` and `prf` and answers `401 Credentials not found` when nothing survives.
  A caller can ask for a credential id no credential can have, which **every** real
  account refuses, so a decoy that returned a challenge anyway was identifiable in two
  requests regardless of account state or policy. The decoy's single fabricated credential
  is filtered the same way, and a decoy shaped without a passkey refuses outright. The
  refusal is `res.send`, not `res.json`; a JSON body would differ in content type.
- `/webauthn/register/start` answers `400 attachment_not_allowed` when the requested
  attachment contradicts a pinned policy, and passes the account's enrolled credentials as
  `excludeCredentials`. A decoy offers its fabricated credential there when its shape has
  one, since an always-empty list says "this subject has no passkey" to anyone who looks,
  and reproduces the attachment branch.

Neither validation writes anything, so reproducing them costs a decoy nothing.

The same rule runs the other way: where a real account's failure answers differ from each
other, a decoy can only match one of them, so the real answers are made to agree.

- `/webauthn/login/finish` refuses an assertion carrying PRF output with
  `400 prf_output_not_allowed` before anything else, for a decoy as for a real account. An
  assertion that fails verification, including one over the wrong challenge, answers
  `401 Authentication failed.` rather than `500`.
- The four OTP verify endpoints answer every failure, a wrong code, no code pending or a
  missing field, with `401 { "error": "Not allowed" }`.
- `/magic-link/check` polled from a device that does not match the request answers `204`,
  as for a link nobody has clicked. The mismatch is still recorded as `magic_link_failed`.

[`tests/integration/authentication/decoyParity.spec.ts`](../tests/integration/authentication/decoyParity.spec.ts)
sends each of these requests as a real account and as a decoy and requires the same status,
body and content type.

### Registering an address that already signs in

`/registration/register` for an address that belongs to a verified account used to answer
with that account's id, a pre-auth token over it, and a code in the owner's inbox. The id
is the one `/login` answers with, so comparing the two told a caller the account existed.
It now answers as a sign-up nobody has claimed: a registration decoy subject, a token over
it and the same fields, with nothing sent to the owner and no `delivery` block. Someone who
forgot they had an account signs in instead.

A registration decoy subject is stable per address and never equal to the `/login` decoy
for it. Its last seven bytes are a keyed tag over the rest, which is how a continuation
recognises it from the subject alone and answers as an unverified sign-up: no passkey,
email OTP open whatever the login methods are, and a login code refused for its phone.
[`decoyParity.spec.ts`](../tests/integration/authentication/decoyParity.spec.ts) runs the
registration phone send for sign-ups with and without a phone against both decoy shapes.
An address whose account was never verified still gets its real id and a new code, since
that is also what a fresh registration produces.

### What this still does not cover

`/webauthn/register/start` used to be reachable with a pre-auth token, and its options echo
the account's email as `user.name`. A decoy has no real address, so it echoed a synthetic
`@example.invalid` one, which separated decoys from real accounts one request past `/login`.
Passkey enrollment has required an access session since 0.11.0
([`src/routes/webauthn.routes.ts`](../src/routes/webauthn.routes.ts)), so neither a decoy nor a
real pre-auth token reaches that endpoint any more.

A decoy is rebuilt from its subject alone, which is a one-way HMAC, so its shape cannot depend on
which kind of identifier was looked up. `/login` finds a phone account by its number, so
such an account always has a phone and is always offered `phone_otp`, while only about
half of decoys are. Where `phone_otp` is an enabled method, a phone identifier whose
answer omits it is therefore a real account.

One exception is forced. A real account with no permitted method is itself answered as a
decoy, so an empty list is something only a decoy could produce, and under a passkey-only
policy that would be every decoy the derived shape gave no passkey to. A decoy whose
derived shape leaves it with no methods falls back to the full permitted set, which is
what a usable account under that policy answers.

### Timing

Identical bodies that arrive at measurably different times still answer the question. The
real path reads the users table, the lockout counter, the credentials table and the login
policy; the decoy path reads only the policy.

`LOGIN_RESPONSE_FLOOR_MS` (default `250`) holds every `200` pre-auth answer from `/login`, real or
decoy, to a minimum, which
removes the difference as long as both paths finish under it. Set it above the slowest
real login the deployment sees.

The same floor holds every answer, success or failure, from each route that accepts a
pre-auth token and from `/registration/register`. There the real path also waits on the
mail or SMS provider and the decoy waits on nothing, so the floor needs to sit above the
provider's usual latency too. A send slower than the floor still arrives later than a
decoy's answer, so a deployment with a slow provider should raise it.
`defineRoute` mounts the hold ahead of authentication for every `auth: 'ephemeral'` route,
and for any other route that sets `responseFloor`. It is an environment variable rather than a
`system_config` key because that schema is shared through `@seamless-auth/types`, and a
key there means a coordinated release across both SDKs for an operational tuning knob.

### What is still observable

- **Account lockout.** A locked account with a passkey continues from `/login` with
  `loginMethods: ["passkey"]`; one without a passkey is answered `423` with
  `retryAfterSeconds`. Only a real account can be locked, so either answer discloses
  existence. It requires prior failed attempts against that specific account, and
  suppressing it would leave a locked-out user with no way to understand what happened.
  The same holds after `/registration/register`: wrong codes lock a real sign-up, and the
  registration decoy for a verified address is never locked. That tells a caller no more
  than locking the account from `/login` already does. Accepted. See
  [Account lockout](#account-lockout).
- **A malformed identifier** answers `400`. This does not depend on whether any account
  exists, so it is not an enumeration signal.
- **External delivery mode** answers a real OTP or magic link request with a `delivery`
  block, the address and the code for the SDK to send, and answers a decoy with none. A
  caller that can read the block can tell. That mode requires a valid internal service
  token, which makes the caller a trusted backend that can enumerate through the admin
  API anyway. Accepted, and the reason it is acceptable is the service token.

  The block used to be fabricated for a decoy instead, for shape parity. It was addressed
  to the decoy's synthetic `@example.invalid` email, and the SDK mailed it, because
  mailing whatever it is handed is the SDK's job in that mode. The domain never resolves,
  so every probe of an unknown identifier became a message the adopter's mail provider
  retried for hours and then bounced against the adopter's sending identity (#321).
  Parity at the SDK's edge is what the fabrication bought, and it is not worth a bounce
  per probe: a decoy skipping the send answers faster than a real account, but that is
  the same difference direct delivery already carries on these endpoints, where the real
  handler's send is in-process and the decoy's is not.

- **A deleted or revoked account** mid-flow is answered as a decoy rather than with a
  distinguishable `401`. That is the intended behaviour, and it means such a user sees a
  continuation that quietly never succeeds rather than a clear rejection.

### Note on 401 vs 403

Automated scans tend to flag `/login` for answering `401` on one path and `403` on
another. The database-error branches, where the identifier lookup itself threw, both now
answer `500 { "error": "Server error" }`, so an outage is reported as an outage rather
than as a failed login. `/login` no longer returns `401` at all.

### Keeping it closed

`defineRoute` refuses to register a route that accepts an ephemeral token and declares no
decoy responder. A new pre-auth endpoint that forgot one would hand the oracle straight
back, and that failure is silent at runtime and invisible in a diff, so it is a
registration-time error rather than a convention.

## Ephemeral (pre-auth) token replay

**Posture: accepted, with mitigating controls named.**

Ephemeral tokens ([`src/lib/token.ts`](../src/lib/token.ts)) are validated by signature and expiry
but are not single-use, so a leaked one can be replayed until it expires.

The window is 5 minutes, counted from the start of the attempt. Steps that hand back a fresh
token mid-flow, the OTP sends among them, re-mint it with the attempt's `jti` and its original
`exp` ([`reissueEphemeralToken`](../src/lib/token.ts)), so re-minting cannot keep an attempt
alive past the window its first token opened, and a re-mint that does not know the attempt it
belongs to is refused rather than given a new window. Account recovery leans on this: the delay
is at least an hour, so completing a request always takes a new attempt that proves the channel
again (see [Account recovery](account-recovery.md#coming-back-after-the-delay)).

Every continuation endpoint that sends an OTP code or a magic link, or verifies a code, is behind
the OTP or magic-link rate limiters, which are keyed per IP, per identity and attempt, and per identity
across attempts (see [Code and link sends per address](#code-and-link-sends-per-address)), so
replay cannot be used to generate OTPs in bulk. Three endpoints that accept an ephemeral token
have only the global per-IP limiter: `POST /webauthn/login/start`, `POST /webauthn/login/finish`
and `GET /magic-link/check`. None of them sends a message. Each call to
`/webauthn/login/start` for an account with a passkey stores a new `webauthn_challenges` row
(the attempt's earlier challenge is marked spent, and no job deletes either), and for an
account with no usable passkey it records `login_failed`, which counts toward that account's
lockout. Moving them behind the flow
limiters is tracked in [issue #600](https://github.com/fells-code/seamless-auth-api/issues/600).
An ephemeral token also cannot be exchanged for anything
on its own: it authorizes a continuation step that still requires the OTP code, the magic-link
token, or a WebAuthn assertion.

That last clause depends on the continuation credential being single use, so it is worth saying
what backs it. A WebAuthn assertion is: the challenge it answers lives in `webauthn_challenges`
with a server-enforced TTL and a per-flow purpose, and
[`consumeChallenge`](../src/services/webauthnChallengeService.ts) spends it on read, before
verification, so no outcome leaves a challenge an assertion could be replayed against.

Making them single-use would mean tracking a `jti` in a short-lived store and consuming it on first
successful continuation. That adds server-side state to a deliberately stateless design and
introduces a failure mode where a dropped response leaves a user unable to retry a step they
legitimately started. Given the short TTL and the limiters, that trade was not judged worthwhile.

Revisit this if the ephemeral TTL is ever lengthened, or if a continuation endpoint is added that
has a side effect worth replaying on its own.

## Email and phone at rest

**Posture: plaintext, by design, and documented as such.**

`users.email` and `users.phone` are stored as plaintext columns
([`src/models/users.ts`](../src/models/users.ts)). They are lookup keys: `/login`, registration,
and admin search all query by them directly.

Encrypting them at rest would require deterministic encryption or a blind-index column so those
lookups still work, plus a backfill migration and a key-rotation story. That is a scoped project
rather than a configuration flag, and it is not currently planned.

Operators who need these fields encrypted at rest should use database-level encryption
(for example RDS/Aurora storage encryption, or full-disk encryption), which protects the same data
without breaking lookups.

## Synced passkeys

**Posture: allowed by default, deployment may block.**

A multi-device credential is synced by a platform password manager, so its
private key exists somewhere outside the authenticator that created it. Every
iCloud Keychain and Google Password Manager passkey is one. That is what a
consumer wants and what an organisation issuing its own authenticators does not.

`authenticator_policy.syncedPasskeys` defaults to `allow`, because it is the only
value under which a stock install enrols the passkey a normal laptop or phone
actually offers. Defaulting to `block` failed the first registration on hardware
the operator had no way to change, which is a posture to be chosen rather than
inherited.

A deployment that keeps every private key on the authenticator that made it sets
`block`, and registration then answers
`403 { "error": "synced_passkey_not_allowed" }`. That is the right setting
wherever the organisation issues its own authenticators, and it pairs naturally
with `attestation: 'direct'` and an AAGUID allow list.

### Judged on eligibility, not current state

The decision is made on WebAuthn's backup **eligibility** flag, surfaced as
`credentialDeviceType: 'multiDevice'`, rather than on whether the credential is
currently backed up. A credential that _can_ leave the device is the exposure
whether or not it already has, and judging on current state would let one
register while unsynced and sync afterwards.

### Restricting authenticator models

`aaguidAllowList` and `aaguidDenyList` restrict which authenticator models may
register, by AAGUID. The deny list is applied first, so a model can be excluded
even when a broad allow list would otherwise admit it.

Both need `attestation: 'direct'` to mean anything. An authenticator that was
never asked to identify itself reports an all-zero AAGUID, so an allow list would
refuse everything. That combination is refused deliberately rather than waved
through, since admitting an unidentified authenticator would make the list
advisory, and the server logs the misconfiguration at startup.

### Requiring a known authenticator refuses self attestation

**Posture: if it cannot be looked up, it is not known.**

`requireKnownAuthenticator` refuses a credential whose attestation the FIDO
Metadata Service cannot be consulted about, which means self attestation and no
attestation, not only a model the service does not list.

The reason is a detail of how attestation works. Metadata is consulted per
attestation format, and only for a statement carrying a certificate chain. Every
format requires one except `packed`, which is also defined without: a statement
the credential signs with its own key. Nothing stands behind such a statement, and
nothing can be looked up for it, so a credential presenting one was previously
admitted without the setting ever being consulted. That made
`requireKnownAuthenticator` do nothing for precisely the authenticators it exists
to keep out.

The cost is real and worth stating: an authenticator that ships no attestation
certificate cannot enrol on a deployment that requires known authenticators. That
is what the setting means. A deployment that wants those authenticators leaves it
`false`, which is the default.

It applies only under `attestation: 'direct'`. Under `none` no credential presents
a chain, so the rule would refuse every registration rather than restrict
anything; the server logs that misconfiguration at startup instead.

One limit, carried over rather than introduced. When the metadata blob cannot be
fetched at startup the server continues without metadata validation, because
refusing every registration on a transient network failure is worse than the risk
it guards against. In that degraded state a certificate chain is checked for
structure and signature but is not traced to any trust anchor, so a self-signed
attestation certificate satisfies this rule where a self attested statement would
not. `credentials.attestationVerified` is false either way, so the audit trail
still shows that nothing was checked. Changing the degraded posture to fail closed
is a separate decision from this one.

### What `attestationVerified` records

`credentials.attestationVerified` is true only when the FIDO Metadata Service held
a statement for the credential's AAGUID. It used to be derived from the attestation
format and whether the service had come up, which claimed a check for credentials
that were never looked up at all.

`credentials.attestationType` sits beside the format and records `none`, `self` or
`basic`. The format alone cannot separate the last two: a manufacturer-signed
statement and one a credential signed for itself are both `packed`.

## Response caching

**Posture: no API response is cacheable unless its route says so.**

Responses carry access, refresh and ephemeral tokens, client secrets, recovery codes and
external delivery payloads, so every response starts with `Cache-Control: no-store`, and
a cache between the adapter and the API cannot keep one. Only routes that publish
public material opt back in: the JWKS (`public, max-age=300`) and the dashboard's
content-hashed assets.

## Token audience

**Posture: `aud` is the deployment's own issuer URL.**

Access and ephemeral tokens are signed with `aud` equal to `ISSUER`
([`src/lib/token.ts`](../src/lib/token.ts)); refresh tokens are opaque random values, not JWTs.
Verifiers enforce the audience: this API checks issuer, audience and `typ` on every token it
accepts ([`src/services/sessionService.ts`](../src/services/sessionService.ts)), so an access token
is never accepted where an ephemeral one is expected or the other way round, and a token of any
other kind is refused. The Seamless adapter checks `aud === audience`, and the deployment contract
requires the adopter's `audience` to equal its `authServerUrl`, which is byte-identical to `ISSUER`.

A per-deployment audience is deliberate. A single global literal such as `seamless-auth` would make
every tenant share one audience string, so a token minted by one instance would satisfy an audience
check on another.

The internal service-token path
([`src/middleware/authenticateServiceToken.ts`](../src/middleware/authenticateServiceToken.ts))
does use `aud: seamless-auth` with `iss: seamless-portal-api`. That is a different token family:
machine-to-machine credentials minted by the portal API, not user tokens minted here. The two
schemes are intentionally separate, and neither verifier accepts the other's tokens. A service token
must carry an `exp` no more than an hour (plus a minute of clock skew) away; adapters mint them for
60 seconds.

## Requests from an origin that is not allowlisted

**Posture: refused by the server, not left to the browser.**

A cross-origin request whose `Origin` is not in `APP_ORIGINS` is answered `403 { "message": "CORS
policy does not allow this origin." }` and the route never runs
([`src/app.ts`](../src/app.ts)).

The alternative, and what this server used to do, is to omit the
`Access-Control-Allow-Origin` header and carry on. The browser then discards the response, so the
caller learns nothing, but the request has already been executed. For an authentication server that
is the wrong way round: a disallowed origin should not be able to make the server act, only to be
denied a reading of what it did.

Two kinds of request are deliberately not refused:

- **No `Origin` header at all.** Server adapters, backends and command-line callers send none, and
  this API's contract is bearer credentials from a trusted server adapter. CORS has nothing to say
  about a caller that is not a browser.
- **Same-origin.** A browser sends `Origin` on every state-changing request, including same-origin
  ones, so without this the admin console at `/console` would need its own host in `APP_ORIGINS`
  despite being served by this very process. The comparison is on host, not scheme, so that it does
  not silently depend on `TRUST_PROXY` being set behind a TLS-terminating proxy.

The refusal carries no `Access-Control-Allow-Origin` header. Naming an allowed origin to a caller
that is not one discloses part of the allowlist and helps the browser not at all.

The refusal writes no audit event. Any caller can send any `Origin`, so it is counted instead; see
[Refusals at the auth gate](#refusals-at-the-auth-gate).

## Refresh rotation

**Posture: one rotation of a refresh token completes, decided by the database.**

Refresh tokens are single use. Rotation reads the session, checks it has not already been
rotated, creates the replacement and links the two, which are four statements. Nothing held
that answer still between them, so two refreshes carrying the same token both passed the
check and both wrote the link. The second write won, both callers ended up with working
refresh tokens, and the replacement belonging to the first was live while reachable from
nothing.

That is the case reuse detection exists for, and it defeated it.
[`revokeSessionChain`](../src/services/sessionService.ts) starts at the presented session
and follows `replacedBySessionId` forward, so it reached the winner and stopped. Someone
who copied a refresh token and raced the legitimate client kept a session the revocation
triggered by that very theft could not reach, while the trail recorded
`refresh_token_suspicious` and reported that it had fired.

`claimSessionRotation` writes the link conditional on it still being unset, in one
statement the database serialises. No affected rows means another rotation got there
first, which is the same thing an already rotated token means, and it is answered the same
way: the replacement this request made is revoked with `rotation_race_lost` and the session
is reloaded to see the link the winner wrote. Inside the replay window the caller then gets
the winner's successor. Outside it the chain is revoked from there, following that link,
and the caller gets `401 refresh_token_reused`.

Outside the replay window below, two refreshes racing each other end the session chain,
the same as presenting a rotated token twice in sequence does. That is the direction this
has to fail: the alternative is that whoever wins the race keeps a session, and the winner
is not always the client that should have it.

### Reuse detection does not expire

A rotated token is reuse however long after its rotation it comes back. The lookup used to
filter on the presented row's own idle window, so a rotated token presented more than
`SESSION_IDLE_TTL` after its row was created matched nothing and was answered as an unknown
token, without ending the chain. A thief who rotated a stolen token kept that chain to its
absolute lifetime while the victim's return was discarded as noise.

[`findRefreshSessionByToken`](../src/services/sessionService.ts) now finds the row by its
fingerprint alone. Any row with `replacedBySessionId` set is answered by the replay window
or as reuse, and only then are revocation and expiry checked, for rows that never rotated.

### Refresh replay window

**Posture: a rotated token is answered with its existing successor for a few seconds, and
is reuse after that.**

Server adapters deduplicate refreshes per process. Behind a load balancer, with replicas or
on serverless, two instances can each receive a request carrying the same expired access
token and both refresh. One wins the rotation and the other used to trip reuse detection,
which signed the user out at random under horizontal scale.

For `REFRESH_REPLAY_WINDOW_SECONDS` (5 by default, at most 60) after a rotation, the
rotated token is answered with the same response the winner got: the same `refreshToken`
and `sessionId`, and a freshly signed access token for that session. This applies only:

- to the immediate predecessor of the chain head. An older ancestor's successor has itself
  rotated, so it is reuse at any time;
- while the successor is still a live head (not revoked, rotated, expired, or cut off by a
  sign-out everywhere), and its owner is not revoked;
- three times per rotation, counted in the database so concurrent replays cannot all spend
  the last one.

Nothing new is minted, so a replay cannot start a parallel chain. The request that loses
the rotation race revokes the replacement it made and is answered from the window too.

Refresh tokens are stored only as keyed fingerprints, so the successor token is kept on the
rotated row encrypted with AES-256-GCM, under a key derived with HMAC from
`REFRESH_TOKEN_LOOKUP_SECRET` and the rotated token itself, bound to the two session ids.
Opening it needs both the server secret and the token being replayed, so a copy of the
database alone reveals nothing. It is cleared when the window lapses and when the chain is
revoked. Deriving the successor deterministically from its predecessor would have needed no
storage, but it would make every later token in a chain computable from any one old token
plus the secret, for the life of the chain.

The window is a deliberate trade: someone who has copied a refresh token and presents it
within seconds of the legitimate rotation gets the same successor without tripping
detection. Past the window, the replay count, or the head moving on, they trip it as
before. Setting the variable to `0` restores strict single use.

### Log out everywhere

"Log out everywhere" (`DELETE /logout/all`, `DELETE /sessions`) and the admin equivalents
(`DELETE /admin/sessions/:userId/revoke-all`, device-replacement recovery, and retiring an
OAuth provider for an organization) used to read a user's sessions and then revoke them one
row at a time. A refresh landing between the read and the writes created a replacement that
nothing revoked, so the user stayed signed in on the device they were trying to remove.

All of them now go through
[`revokeAllSessionsForUsers`](../src/services/sessionRevocation.ts), which revokes with one
`UPDATE ... WHERE user_id = ? AND revoked_at IS NULL` and first records
`users.sessions_revoked_before`. A session created at or before that time is refused by
`validateSessionRecord` and by `POST /refresh` even if its own row was never revoked, and a
refresh re-reads the cutoff after it claims the rotation, so a rotation that started before
the revoke cannot hand out a working session. It answers `401 invalid_refresh_token`, revokes
the session with `revokedReason: 'sessions_revoked'`, and records `refresh_token_failed` with
`refusal: 'sessions_revoked'`.

The comparison uses the API's clock for both sides. Instances with skewed clocks can refuse a
session created within the skew after a revoke-all, which signs that user in again rather than
leaving a session alive.

### Absolute and idle lifetime

Rotation does not extend a session. Every session in a chain carries `chainStartedAt`, the time of
the sign-in that began it, and a rotated session's `expiresAt` is `chainStartedAt` plus
`refresh_token_ttl` (`REFRESH_TOKEN_TTL`, which must be set), whatever happened in between
([`src/controllers/authentication.ts`](../src/controllers/authentication.ts)). A client that
refreshes constantly is still signed out at the absolute limit. Shortening `refresh_token_ttl`
applies to chains already running: the next refresh past the new limit revokes the session.

Separately, `session_idle_ttl` (`SESSION_IDLE_TTL`, default `8h`) ends a session that has not been
refreshed for that long. Using an access token does not extend it; only a refresh does. A refusal for either reason is recorded with `absolute_lifetime_reached` or
`idle_timeout`, so the trail says which limit ended the session.

## Concurrent sessions per user

**Posture: uncapped by default, and a cap evicts rather than refuses.**

`max_concurrent_sessions` bounds how many sessions one user may hold at once. It
defaults to no limit, so an instance that predates the setting is unaffected.
Unlimited is `null` rather than `0`, and the schema refuses `0`, because zero
would otherwise read as "no sessions allowed" and lock every user out of a
deployment that meant to remove the cap.

When a signed-in user is at the limit, the new sign-in **succeeds** and their
oldest session is revoked with `revokedReason: 'concurrent_session_limit'`, and a
`session_evicted` auth event names the session that ended. Refusing the new
session instead would lock a user out of the device in front of them until
something they may not have access to expires, which for the shared workstations
this setting exists to protect is the common case rather than the edge one.

Lowering the limit leaves users above it. Each converges on their next sign-in,
which evicts everything above the cap in one pass rather than shedding one
session per login indefinitely.

Enforcement runs before the new session row is created, so the limit counts the
session about to exist: at a limit of 3, a user holding 3 ends up with 3, not 4.
It never throws. A session that cannot be revoked is logged and the sign-in
continues, because failing an authentication over a housekeeping step is worse
than briefly exceeding the cap.

This is NIST 800-53 AC-10.

## Account lockout

**Posture: repeated wrong codes lock the code factors, never the passkeys.**

The policy is `lockout_policy` (`LOCKOUT_POLICY`), default
`{ "enabled": true, "maxFailures": 10, "windowSeconds": 900, "lockoutSeconds": 900 }`
([`src/services/lockoutPolicyService.ts`](../src/services/lockoutPolicyService.ts)).

- **When it locks.** When `maxFailures` failed attempts fall inside one `windowSeconds` window. It
  is not a rolling count that unlocks as old failures age out.
- **How long.** `lockoutSeconds`, measured from the most recent of the last `maxFailures` failures,
  which is the one that crossed the threshold unless more were recorded after it.
  `retryAfterSeconds` in the `423` answer is the time actually left.
- **What counts.** Failed logins, OTP codes, TOTP codes (sign-in and step-up) and magic links
  against the account, recorded in `auth_failures` (`LOCKOUT_FAILURE_TYPES` in
  [`src/services/authFailureCounter.ts`](../src/services/authFailureCounter.ts)). Failed passkey
  assertions do not count, because an assertion cannot be guessed.
- **What it blocks.** The code factors. Passkey sign-in is not subject to lockout, so `/login` for a
  locked account with a passkey continues with `loginMethods: ["passkey"]`, and answers
  `423 account_locked` only for an account with no passkey.

The reason passkeys are spared is that `/login` mints an ephemeral token from an identifier alone.
Anyone who knows an address can submit wrong codes until the account locks, and before 0.19.0 that
locked the owner out of every method, passkeys included (GHSA-66gq-4pwg-33jq). An account with no
passkey can still be locked out this way, which is the cost of lockout protecting a guessable
factor. Enrolling a passkey keeps a user able to sign in through a lock someone else triggered.

The counter lives in Postgres, so every instance of a deployment sees the same count. When it cannot
be read, the account is treated as locked (see [An unknown count means locked](#an-unknown-count-means-locked)).

## Code and link sends per address

**Posture: one attempt cannot spend another attempt's send allowance or void its magic links.
OTP codes are one per account and channel, so a new code from any attempt replaces the last.**

The same thing that makes lockout a denial-of-service lever applies to message sends: `/login`
mints an ephemeral token from an address alone, so anyone can start attempts for someone else's
address. Previously the OTP and magic link identity limiters keyed on the address only, and a
magic link request expired every earlier link for the account, so a stranger could keep those
methods unavailable to the owner.

- **Per attempt.** `flow_rate_limits.otp.perIdentity` and `magicLink.perIdentity` (default 5 per
  15 minutes) bound one attempt for one address: the address plus the ephemeral token's `jti`,
  or the requester's IP for a request without one. Another attempt for the same address has its
  own allowance.
- **Per address.** Every attempt for one address together is capped at four times `perIdentity`
  (20 by default), so minting fresh attempts still cannot message an address without bound. With
  the default limits a single network location cannot reach the OTP cap, because `otp.perIp` is
  10; the magic link cap equals `magicLink.perIp`, so one location can just reach it.
- **Links.** Requesting a magic link expires only earlier links from the same attempt. A link
  another attempt is waiting on stays usable until it expires or is used.
- **Codes.** An account holds one pending email code and one pending phone code, stored on the
  user row ([`src/utils/otp.ts`](../src/utils/otp.ts)). Every send for that channel, from any
  attempt, replaces it, so a code the owner received stops working as soon as someone else's
  attempt sends another, and the owner has to request a new one. The per-attempt and
  per-address limits above bound how often that can happen. Per-attempt codes are tracked in
  [issue #600](https://github.com/fells-code/seamless-auth-api/issues/600).

What remains: a stranger can void the owner's pending code with each send, up to the per-address
cap. A stranger with several network locations can fill that cap for the window, and the owner
then waits it out, as with lockout. Wrong codes from every attempt still
count toward lockout together, because lockout is per account (see [Account lockout](#account-lockout)).

## Recovery codes and lockout

Redeeming a recovery code (`POST /recovery-codes/redeem`) is rate limited like an OTP but is
not subject to lockout and does not count towards it. Codes carry 50 bits, so guessing one
under the flow limits is not practical, while counting failures would let anyone who knows an
address lock its owner out of the one way back in that does not need an administrator. The
session a code issues is restricted to enrolling a new factor; see
[docs/account-recovery.md](./account-recovery.md).

## Break-glass admin

Accounts in `BREAK_GLASS_EMAILS` that hold `admin:write` are exempt from sign-in policy, so no
policy change can leave a deployment with nobody able to administer it. The exemption is set in
the environment rather than in `system_config` for that reason. It is narrow by design: a
break-glass account can only sign in with a passkey, TOTP or a recovery code, never with email OTP,
SMS OTP, a magic link or OAuth, because those prove control of an address or an outside identity,
which is what someone taking the account over would have. Session issuance enforces this as a
backstop as well as each endpoint. TOTP stays subject to lockout. Every sign-in that relied on the
exemption is a `break_glass_sign_in` event with `severity: "high"` and is emailed to every admin;
see [Break-glass admin](./admin-operations.md#break-glass-admin).

The cost is a standing exception to policy for a few named accounts, which is why each must hold
the admin role to count, why their use is loud, and why their factors belong offline.

## Audit write failure

**Posture: the trail may be lost, no security control may be.**

`AuthEventService` still swallows a failed write to `auth_events`. 137 call sites
await it, many from inside error handlers, so throwing there would turn a
bookkeeping failure into a failed request and would take down the very paths that
report problems.

What changed is that a failure is no longer silent, and no longer takes anything
with it.

### Nothing security-relevant is derived from the audit trail

Account lockout used to count failed attempts by querying `auth_events`. The
control and its telemetry were one data path, and that path fails open: a
condition that degraded audit writes while leaving the service running stopped
failures being counted, so lockout silently stopped enforcing on every account
while authentication carried on. Disk exhaustion, a table lock, a failed
migration or pool exhaustion would all do it, and the missing records are the same
missing records that would have shown it happening.

Failed attempts are now recorded in `auth_failures`, written separately from the
audit event and read only by the lockout policy. Losing the trail no longer loses
the control.

### An unknown count means locked

`getUserLockoutStatus` refuses rather than guessing when it cannot read the
counter. An authentication the server cannot vouch for is refused with the same
`423` a locked account gets, rather than admitted because the count came back
empty.

### Failures are reported where monitoring already looks

`GET /health/status` answers `200 { "message": "System up, audit degraded",
"degraded": { "audit": { … } } }` for five minutes after a failed audit write. The
healthy body is unchanged, so anything already parsing it is unaffected, and the
status stays `200` because the service is still serving and should not be pulled
from a load balancer for this. This is the defined action NIST 800-53 AU-5 asks
for on audit logging failure; a line in the application log is not one, because
nothing reads it.

### What is still accepted

An audit write that fails is still a lost record. Recording is best effort by
design, and the tradeoff is stated here rather than made by default. A deployment
that needs authentication to fail closed on audit failure does not have that
option today.

`auth_failures` rows are not pruned. `auth_events` retention (`AUDIT_RETENTION_DAYS`) does
not cover them, because lockout only ever reads a short window of them.

## Audit trail integrity

`auth_events` is append-only and tamper-evident (NIST 800-53 AU-9).

### What the database enforces

- **Hash chain.** An insert trigger gives every row a `seq` and a
  `hash = sha256(prev_hash || payload)`, where the payload is every column except
  `updated_at` in a fixed canonical form (`auth_event_payload`). The chain head lives in a
  one-row table, `auth_event_chain_head`, advanced with an UPDATE so that concurrent
  inserts queue on its row lock rather than linking to the same predecessor.
- **Append-only.** A trigger refuses every UPDATE and TRUNCATE on the table, and every
  DELETE unless the transaction has set `seamless.audit_retention = 'on'`.
- **A protected head.** A trigger on `auth_event_chain_head` refuses INSERT, DELETE and
  TRUNCATE, and refuses any change to `seq` or `last_hash` that does not come from the
  insert trigger. The insert trigger runs as SECURITY DEFINER, so the application role
  needs no write access to those columns. Without this, a role that could delete the
  newest events could move the head back to match and the chain still verified.
- **No user foreign key.** It used to null `user_id` when a user was deleted. A row now
  keeps the id of the user it was about after that user is gone. The id is a UUID, and
  removing old rows is a job for retention, not for user deletion.

The retention setting is not an access control. `seamless.audit_retention` is a custom
setting, and any session can set it, so the trigger only stops the application deleting
events by accident. What decides who can delete events is the DELETE privilege, which is
why the grants below take it away from the application role.

### A signed head

With `AUDIT_CHAIN_KEY` set (see [configuration](./configuration.md#audit-retention)), the
head also carries `signature`, an HMAC-SHA256 under that key of the head's `seq` and hash,
and `signed_seq`, the `seq` it was made for. The database never sees the key. Every insert
moves the signature onto the new head in the same transaction, while the head is still
locked.

A head moved back over a truncated tail, or onto forged events, then has no valid
signature, and making one takes the key. This holds even against a role that owns the
tables and can disable their triggers.

The application only signs forward from a signature that verifies. A head that is
unsigned, or whose signature is wrong, stays that way and keeps failing the check, since
signing over it would erase the evidence. The head trigger also refuses clearing the
signature or moving `signed_seq` backwards.

Setting it up:

- **New deployment.** Set `AUDIT_CHAIN_KEY` before the first migration. The migration
  that adds the signature signs the head when the key is set while it runs.
- **Existing deployment.** Set `AUDIT_CHAIN_KEY` on every instance, then run the upgrade.
  If the key was not set while the migration ran, sign the head once by hand with
  `node dist/scripts/sealAuditHead.js`, run with the server's database environment. It
  refuses a chain that does not verify.
- **Every instance needs the same key.** An event written by an instance without it leaves
  the head unsigned (`head_unsigned`) until an instance with the key writes the next one.
- **Rotating the key.** Set the new key on every instance and run the seal script once.
  Until then the check reports `head_mismatch`, and new events are not signed.

Without the key nothing is signed, the check works as before, and its report carries
`headSigned: false`. Production logs a warning at boot while the key is unset.

### Checking it

`GET /admin/auth-events/integrity` (admin, read) recomputes every hash and reports the
first failure:

| `reason`        | Meaning                                                                                    |
| --------------- | ------------------------------------------------------------------------------------------ |
| `hash_mismatch` | the row's content no longer matches its hash: it was edited                                |
| `sequence_gap`  | rows are missing from the middle of the chain                                              |
| `broken_link`   | `prev_hash` does not match the previous row: rows were reordered                           |
| `head_mismatch` | the newest rows are missing, the head itself was changed, or its signature does not verify |
| `head_unsigned` | `AUDIT_CHAIN_KEY` is set and the head has no signature, or one for an older `seq`          |

It also returns `head` (the latest `seq` and hash), `headSigned`, and `anchorHash`, which
is the `prev_hash` of the oldest remaining row. Once retention has removed old rows, that is
the hash of the last row archived, and it ties the remaining chain to the archive.

### What it does not stop

A role that owns the tables can disable the triggers and rewrite the whole chain
consistently. Without the key it can also move the head to match, and with the key it can
still put back an older head and signature that it copied while they were current. Nothing
inside the database can detect either, so two things outside it close the gap:

1. **Least privilege.** Run migrations as the table owner and the application as a role
   that cannot change the trail or its head:

   ```sql
   REVOKE UPDATE, DELETE, TRUNCATE ON public.auth_events FROM seamless_app;
   REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.auth_event_chain_head FROM seamless_app;
   GRANT SELECT ON public.auth_event_chain_head TO seamless_app;
   GRANT UPDATE (signed_seq, signature) ON public.auth_event_chain_head TO seamless_app;
   REVOKE CREATE ON SCHEMA public FROM PUBLIC, seamless_app;
   ```

   Postgres 15 and later no longer grant CREATE on `public` to everyone, but a cluster
   upgraded from an older version keeps that grant. No role but the owner should create
   objects in the schema the audit functions live in.

   The application keeps INSERT on `auth_events`, which the insert trigger chains, and may
   only write the signature columns of the head, which it cannot forge without the key.
   The retention job needs DELETE on `auth_events`, from a separate role
   (`AUDIT_RETENTION_DATABASE_URL`). That role can still delete the newest events, but it
   cannot move the head, so the check reports the loss as `head_mismatch`.

2. **External anchors.** Record `head` somewhere the database cannot reach: the evidence
   package, a ticket, or a log store. The retention job logs it daily. A later check whose
   chain does not pass through a recorded head shows the history was rewritten.

### Retention and export

`AUDIT_RETENTION_DAYS` (see [configuration](./configuration.md#audit-retention)) expires
events by archiving them to `AUDIT_ARCHIVE_DIR` and only then deleting them. Retention only
ever removes a contiguous run from the start of the chain, and never the newest event, so
what remains still verifies. Its first `prev_hash` is the last hash in the newest archive
file.

`GET /admin/auth-events/export?from=&to=` (admin, read, fresh step-up) streams every event
in a period as one download, in the same format as the archive files:

- One JSON object per line, in `seq` order. Each carries every column, plus `prevHash`,
  `hash`, and `payload`, the exact text the database hashed.
- A final `manifest` line with `format`, `count`, `firstSeq`, `lastSeq`, `anchorHash` and
  `lastHash`. A file without it is incomplete.
- The period becomes a contiguous `seq` range, so the export verifies on its own. It may
  therefore include a few events stamped just outside the period by replicas whose clocks
  differ.
- The export itself is recorded as an `informational` event with
  `metadata.action = 'auth_events_exported'`.

To verify a file without the database, check each line:
`sha256(prevHash + payload) == hash`, and `prevHash` equals the previous line's `hash`, or
the manifest's `anchorHash` for the first line. For example:

```js
const lines = readFileSync(file, 'utf8').trim().split('\n').map(JSON.parse);
const manifest = lines.pop();
let prev = manifest.anchorHash;
for (const e of lines) {
  const hash = createHash('sha256')
    .update((e.prevHash ?? '') + e.payload, 'utf8')
    .digest('hex');
  if (hash !== e.hash || e.prevHash !== prev) throw new Error(`broken at seq ${e.seq}`);
  prev = e.hash;
}
```

### Records retention schedules

The retention period is a records decision, not a product default. Authentication audit
events are records for a public body, so `AUDIT_RETENTION_DAYS` should come from the
schedule that applies to the jurisdiction, and the archive directory is where the
"retain, then dispose" part of that schedule happens. Nothing here maps a specific state
schedule yet. That mapping belongs here once a jurisdiction's schedule has been read.

## Step-up on admin writes

**Posture: an admin access token alone cannot change who signs in.**

An access token is a bearer credential, and the adapter turns a browser cookie into one. Whoever holds it, including someone who lifted it from a compromised
browser or log, could previously edit system config, OAuth providers, roles, users,
organizations and sessions with nothing more. The console asked for a step-up before those
writes, but only in the browser, so any other client skipped it.

`requireStepUp()` now sits behind `requireAdmin('write')` on every one of those routes, and on
the audit export. It reads the step-up time from the session row the token is bound to, so a
step-up has to happen on that same session within five minutes. The full route list and the
`403 step_up_required` body are in
[Admin Operations](./admin-operations.md#step-up-on-admin-writes).

A step-up only counts when it is made with a factor the account had before the session signed
in. A passkey or TOTP added since, by whoever holds the session, cannot vouch for that session;
it is accepted after the next sign-in. For a session from a token exchange, "signed in" means
the earliest session in its lineage, and a lineage that cannot be read counts no factor at all.

Adding a factor needs proof as well. Passkey and TOTP enrollment, phone registration and
recovery code generation answer `403 step_up_required` until an account that already has a
passkey or TOTP has stepped up, and `403 reauthentication_required` to an account with neither
whose sign-in is more than five minutes old. A recovery session is exempt, since enrolling is
what it is for. Deleting a passkey (`DELETE /users/credentials`) and deleting one's own account
(`DELETE /users/delete`) also need a fresh step-up, so an account with no passkey or TOTP cannot
delete itself; an administrator can.

### What is still accepted

- **A fresh step-up is a window, not a per-request proof.** For five minutes after a step-up,
  the session's access token makes guarded writes on its own. Shortening the window is a
  `requireStepUp({ maxAgeSeconds })` change per route.
- **A factor added in a session is trusted from the next sign-in.** Enrolling it needs the
  proof above, not a second factor's approval after the fact, and the owner is not yet sent a
  notice when one is added.
- **An account with no factor can add its first one with a recent sign-in alone.** It has
  nothing else to prove with.
- **Enrollment invites are not guarded.** They email existing users a sign-in link and change
  no account.

## Refusals at the auth gate

**Posture: only a credential this server issued is worth a row.**

`verifyBearerAuth` refuses a request before any handler runs, and that refusal used to
leave an application log line and nothing durable. Failed OTP codes, failed assertions
and locked accounts all reach `auth_events`; a caller presenting the wrong kind of token
at a protected route did not.

The gap became a specific one when passkey enrollment moved to `auth: 'access'`. An
ephemeral token proves possession of an address and nothing more, so offering one at
`/webauthn/register/start` is the account takeover probe that gate exists to stop.
Refusing it is the right answer. Refusing it invisibly is not.

A refused bearer now writes `bearer_token_failed` when, and only when, the token
verifies against this issuer's keys and its `typ` is not the one the gate requires. The
row carries the expected and presented types, the matched route pattern, and the token's
subject.

### Why not every 401

The refusals left out are the ones anybody can manufacture. A missing header, a malformed
string, an unknown `kid`, a bad signature and an expired token all cost a caller nothing
to produce, and one scanner, or one signing key rotation retiring every outstanding token
at once, would fill the window with rows that name nobody. A token of the wrong type has
to have been minted here first, which bounds the volume to real flows and keeps the rows
worth reading.

Widening this waits on retention and bulk export
([issue #173](https://github.com/fells-code/seamless-auth-api/issues/173)). Until a window
can be pruned, a high-volume event type costs the trail more than it adds.

### Other free refusals

The same rule holds outside the bearer gate. These answer exactly as before but write no
audit event:

- a request from an origin `APP_ORIGINS` does not allow (`403`)
- a request to a route that does not exist (`404`)
- `POST /refresh` with no bearer token, or with one that matches no session (`401`)

Each audit row is part of the hash chain, and writing one takes the chain head row lock, so
a scanner at the general rate limit used to grow the trail and queue real sign-ins behind
its writes. These refusals are counted in process instead, and each instance logs a
one-line summary (`Unauthenticated refusals in the last 60s: ...`) at most once a minute,
when it sees one. Alert on that line, not on the trail.

A refresh token that does match a session is still recorded as `refresh_token_failed`,
against that session and its user, whether the session expired, idled out or was revoked.
This server issued that token, so the row names somebody.

Where audit rows are still written, the caller-chosen parts are capped: the stored user
agent at 512 characters, and the route a refused bearer records at 256.

### The subject is metadata, not `user_id`

A refused token has established no principal, so the event records `userId: null`. The
subject is kept in metadata, where it says whose flow token is being offered without
asserting that the caller is that user. It also could not be a foreign key: an ephemeral
subject may be the decoy `/login` mints for an address with no usable account, which
resolves to no row at all.

Read the row as "this account's flow token was offered here", not as "this account did
it". `/login` mints an ephemeral token from an address alone, so anyone who knows an
address can produce a row naming its owner. That is the same reason `userId` is null:
the subject is what the token claims, and the token proves possession of an address,
not of the account.

### It changes no response

The event is written server side and never reflected to the caller. The refusal answers
the same `401 { "error": "unauthorized" }` whether or not a row is written, so the decoy
rules above are untouched.

## Version and route map

`GET /health/version` and `/.well-known/seamless-adapter.json` answer without
credentials in every mode, and both name the running release. This is accepted
(decided 2026-12-04,
[#601](https://github.com/fells-code/seamless-auth-api/issues/601)).

The adapter manifest has to stay public: server adapters fetch it before they hold
any credential, to learn which routes to proxy and with which token. Its route map
already narrows the release to a range, so hiding `/health/version` alone would not
hide the version, and the operator checklist reads `/health/version` on a fresh
deployment to confirm which release is running. The source and the security
advisories are public, so the version tells a reader which published fixes a
deployment has, and nothing about its configuration or data.

What keeps an older release safe is upgrading it, not hiding its number. A
deployment that does not want either endpoint reachable from the internet can block
`/health/version` at its reverse proxy and serve the manifest only to its own server
adapters.

## Static analysis triage

**Posture: gated on a zero baseline, deliberately.** CodeQL runs on every pull request,
on every push to `main`, and weekly on a schedule. The
[workflow](../.github/workflows/codeql.yml) fails when any alert is open, not only when a
pull request introduces one.

### Why the gate sits at zero rather than on new alerts

Failing only on newly introduced alerts is the easier setting, and it leaves a standing
baseline that belongs to nobody. The baseline this repository started with was ten alerts,
and it had grown to twenty-five before anyone read the list, including two whose rule names
(`js/insufficient-password-hash`, `js/clear-text-logging`) would have looked alarming to
whoever eventually did. A list that is permanently non-empty teaches reviewers to scroll
past the security tab, which is how a real finding gets missed.

So every alert ends in one of two states: fixed, or dismissed in the security tab with a
written reason. The steady state is zero, and any open alert is by definition something
nobody has looked at yet. This is the NIST 800-53 RA-5 expectation that scan results are
remediated or formally accepted, rather than accumulated.

The gate reads the code scanning API rather than the analysis exit status, because CodeQL
does not fail its own job on findings. It fails closed: an unreadable or unexpected response
is an error, not an empty alert list. It is skipped for pull requests from forks, whose
token has no `security-events` scope; those alerts are caught when the branch reaches `main`.

### Standing dismissals

Two fixes are invisible to CodeQL because they are not on the taint path it follows. Both
were verified by reading the code rather than by trusting the rule name, and both are
expected to reappear on a rescan.

- **`js/log-injection`** in [`app.ts`](../src/app.ts),
  [`routeLogger.ts`](../src/middleware/routeLogger.ts) and
  [`oauthProviders.ts`](../src/controllers/oauthProviders.ts). Untrusted values do reach log
  messages through template strings, in these places and potentially in any future one.
  The fix is central: every line is rendered through the winston `printf` format in
  [`logger.ts`](../src/utils/logger.ts), which applies `redactSensitiveText` and then
  `escapeLogControlCharacters` before the string reaches a transport. `CR` and `LF` are
  escaped, so a newline in an untrusted value cannot forge a log record. CodeQL follows the
  taint to the `logger.*` call and stops there; it does not model the sanitiser inside the
  transport. Sanitising at each call site instead would close the current ones and rot on the
  next interpolation added anywhere in the codebase.
- **`js/remote-property-injection`** in [`redaction.ts`](../src/utils/redaction.ts). The
  redacted output is built on `Object.create(null)`, so a `__proto__` key arriving in
  untrusted audit metadata becomes an ordinary own property and is recorded as data. On a
  normal object literal that key would reach the prototype setter instead, which is the bug
  that was actually there: the key vanished from the output unredacted while replacing the
  object's prototype with caller-supplied content. CodeQL does not model the null-prototype
  receiver.

If either reappears, it should be dismissed on this footing rather than closed by scattering
sanitiser calls onto the taint path.

### What is still accepted

A dismissal is a judgement, and a wrong one is invisible afterwards. The reasons are recorded
in the security tab and repeated here so that a dismissal can be argued with later. The
`security-extended` query suite is used rather than the default, which raises the false
positive rate on purpose: rules like weak randomness and unsafe comparison are worth reading
on an authentication server even when most of their hits are noise.

One user-controlled bypass in
[`loginPolicyService.ts`](../src/services/loginPolicyService.ts) was a true positive and is
not dismissed. It is tracked as
[issue #213](https://github.com/fells-code/seamless-auth-api/issues/213), because a
client-supplied `passkeyAvailable` can turn off `passkey_login_fallback_enabled`, and
deciding what a passkey-incapable client should see under a passkey-only policy is a product
question rather than a cleanup.
