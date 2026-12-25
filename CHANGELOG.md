# seamless-auth-api

## 0.26.0

### Minor Changes

- fe8dff1: `GET /admin/users` and `GET /admin/sessions` filter and sort across every row. Users filter by role, verification, live session, and last sign-in (`signedInSince`, `notSignedInSince`, `neverSignedIn`). Sessions gain `search`, `usedSince`, `notUsedSince` and `expiresBefore`. Both take `sort` and `order`, and answer with `appliedFilters`, the parameters that shaped the result. Both lists now have a stable order, so a row no longer repeats or goes missing between pages, and `%` and `_` in a user search match literally.

### Patch Changes

- 4f95dd4: The admin console served at `/console` is now dashboard v0.16.1. Users and Sessions filter across every row using the new list parameters, including "Signed in now" for users with a live session, and the Users, Sessions, Events, Organizations and Enrollment tables show 10, 25, 50 or 100 rows per page. It also updates `es-toolkit`, bundled with the charts, for GHSA-mc5p-3gj7-h877. Table rows, navigation links, tabs and filter chips show their hover, focus and selected colors again, and the pinned Actions column no longer covers the column filters on narrow windows.
- 1aed217: Updates `axios` to 1.23.0 (GHSA-26pv-57r2-4g6r and GHSA-6746-99mh-37fc, high) and `semver` to 7.8.6 (GHSA-rfgr-cjwv-66j6, moderate). `axios` is installed through the Twilio messaging package.

## 0.25.0

### Minor Changes

- 5487879: Adds `GET /internal/metrics/lifetime` (admin read) for lifetime totals: users created, sign-in successes and failures, success rate, OTP codes sent, passkey sign-ins, and every audit event recorded. A new migration adds the `lifetime_totals` table, which database triggers move forward on every insert into `auth_events` and `users`, so audit retention and deleted users do not lower the figures. The application role needs no write access to it, and any direct write, delete or truncate is refused. Totals start from the rows present when the migration runs, and `countedSince` reports the earliest row covered, so a deployment that pruned events before upgrading is not told it is seeing all time.
- 94f00b5: One-time codes are now stored per sign-in or registration attempt instead of in a single slot on the user.

  Before, every email and phone code for an account lived in one pair of columns on `users`. Starting a flow for an address replaced the code the owner was waiting on, and a recovery resume wrote its code over the open request's. Now:

  - A new `one_time_codes` table holds each code hashed, keyed by user, channel and the attempt that asked for it (the ephemeral token's attempt, or the access session). Sending again for the same attempt replaces only that attempt's code.
  - **Breaking:** a code verifies only on the attempt that requested it. A client that starts a new attempt (a second `POST /login`, for example) must send a new code on that attempt rather than submit one sent to the earlier one.
  - A code also verifies only while the account still holds the address it was sent to.
  - Spending a code and applying the verification happen under a lock on the user row, so a verification and an account claim racing each other can no longer act on a stale copy of the account. Magic link and OAuth claims take the same lock.
  - Claiming an unverified account (by email code, magic link or OAuth) drops the codes other attempts requested before the address was proven.
  - Account recovery always opens its own `awaiting_code` request. A resume records the request it resumes (`resumesRequestId`) and no longer replaces the owner's code on it.

  The migration adds the table and the column. The old code columns on `users` stay in place and are no longer read, so an instance on the previous release keeps working during a rolling deploy. A code sent by the previous release does not verify on this one; it expires within five minutes and a new one can be sent. A recovery resume started on this release but verified on an instance still running the previous one opens a new recovery request instead of resuming, which only restarts the delay.

- 9f08553: Phone numbers are now unique only once verified, and `POST /registration/phone` no longer answers 409.

  Before, a unique constraint covered every row. Registering a stranger's number on an account, without proving it, kept the number's owner from ever adding it. The 409 from `POST /registration/phone` also told any signed-in caller whether a number was registered. Now:

  - A migration replaces the `users_phone_key` unique constraint with a unique index on `phone` where `phone_verified` is true. Any number of unverified accounts may hold the same number. Verifying it claims it.
  - `POST /registration/register` drops a supplied phone only when another account has verified it.
  - **Breaking:** `POST /registration/phone` sends a code whether or not another account holds the number, and no longer answers 409.
  - `POST /registration/phone` is now also limited per destination number, at four times `flow_rate_limits.otp.perIdentity` per window. Without the 409, that limit is what bounds how many codes other accounts can send to one number.
  - User import treats a number as taken only when another account has verified it.
  - `PATCH /admin/users/{userId}` answers 409 instead of 500 when another account already holds the email or has verified the phone.
  - **Breaking:** `POST /registration/phone/verify` and `POST /otp/verify-phone-otp` answer 409 (`Phone number in use`) when another account has already verified the number. That is the only point where it shows, and only to someone who has just proven they hold the phone.

  The down migration restores the full unique constraint and fails if two accounts hold the same number.

### Patch Changes

- d79f169: The security anomaly feed (`GET /internal/security/anomalies`) no longer lists ordinary sign-in friction. A sign-in failure is left out when its attempt went on to succeed after no more than two failures, so a mistyped one-time code followed by the right one is not flagged. Attempts that never succeed, failures with no attempt id, and attempts with three or more failures are still listed in full. The decoy `login_failed` that `/login` records for an unknown identifier is left out when that same email or phone number is registered within 10 minutes, so a client that tries sign-in before sign-up no longer looks like a probe. A sign-up for a different address explains nothing, so unknown-identifier lookups stay visible. To match the two, the decoy `login_failed` now records `metadata.lookupRef` and `user_created` records `metadata.lookupRefs`: keyed digests of the identifier under `DECOY_SUBJECT_SECRET`. These keys are additive. `total` follows the same rules, the response shape is unchanged, and every event is still recorded.
- 4902379: The concurrent session limit (`max_concurrent_sessions`) now evicts the sign-in that started first, rather than the session row created first. A refresh writes a new row, so a session that refreshed often used to look newest and was never the one evicted. Eviction is now conditional on the row still being the head of its chain, and follows a refresh that rotated it so the replacement is evicted instead. Counting, evicting and creating a session now hold a per-user lock, so parallel sign-ins can no longer each count the same sessions and leave the user above the limit. A refresh that has inserted its replacement but not yet claimed it counts as one sign-in. With no limit configured, nothing is locked.
- 4bf002c: The admin console served at `/console` is now dashboard v0.15.0. Since 0.24.0 this API holds every magic link until it is confirmed with the code from the link's fragment, and the v0.14.0 console confirmed with the token alone: a link opened on the device that asked for it showed the other-device prompt, and approving it failed with `400`. v0.15.0 reads the code, confirms at once on the same device, and sends the code with an other-device approval. It also shows the lifetime totals from `GET /internal/metrics/lifetime` on the overview.
- 0505e34: Removing a passkey with `DELETE /users/credentials` now signs out every other session on the account. The session that made the request is kept, since it has just passed a step-up. A passkey is usually removed because its device is lost or no longer trusted, and a session signed in from that device used to stay valid until it expired. The `credentials_deleted` audit event records how many sessions were ended, and each one is revoked with the reason `credential_deleted`. Access tokens a server adapter verifies locally still last until they expire.
- 4b3a1b3: Magic links to a native-app target in `magic_link_redirect_uris`, such as `myapp://auth`, are now delivered by direct messaging. The API passes the app schemes from that list to `@seamless-auth/messaging`, which only sends `http:` and `https:` links otherwise; before, these links were accepted and then failed to send. An entry whose scheme a browser or mail client handles itself, such as `javascript:` or `data:`, is left out with a warning, and links to it are not sent.
- 711f449: Depend on `@seamless-auth/messaging`, `@seamless-auth/messaging-aws` and `@seamless-auth/messaging-twilio` `^0.3.2`. Direct email delivery now HTML-escapes the app name, code and link in the built-in templates and checks its inputs more strictly: the app name must be a single line, sender and recipient addresses must be a single well-formed address (bare or `Name <address>`), and sign-in and magic links must be `http:` or `https:`. A deployment whose app name or sender address breaks these rules will see sends refused until the value is corrected.
- 6370254: Callouts and OAuth provider requests each open a connection of their own instead of sharing Node's keep-alive pool, so the connect-time checks for `CALLOUT_PRIVATE_HOSTS` and `OAUTH_PROVIDER_PRIVATE_HOSTS` always run for the request they guard. A callout host is now compared with the `ISSUER` host without case or a trailing dot, and a callout to a private or loopback address and port the `ISSUER` host resolves to is refused as pointing at the API itself. The version on `/health/version` and the adapter manifest stays public; `docs/security-posture.md` records why.
- 8470a21: Secrets named by configuration can now be pinned to the hosts they may be sent to. Set `<NAME>_HOSTS` (for example `GOOGLE_CLIENT_SECRET_HOSTS=oauth2.googleapis.com`) and an OAuth provider whose token endpoint, or an OTLP audit sink whose endpoint, is not among those hosts is refused, when written where the endpoint is known and always before each token exchange or send. Pinning is recommended in production. An unpinned secret is still sent, and production logs a warning naming its variable once.
- ac18916: Tightens three sign-in flows.

  - `POST /webauthn/login/start` and `POST /webauthn/login/finish` are now rate limited per attempt (10 per window) and per address (ten times `flow_rate_limits.otp.perIp`, 100 by default). `GET /magic-link/check` is limited per attempt (300 per window, enough to poll every few seconds for the whole life of a link). These use the `flow_rate_limits` window. Before, only the global limiter applied. No cap spans an account's attempts: a pre-auth token comes from an address alone, so a stranger could spend that cap to block the owner.
  - A passkey sign-in start that matches no credential on the account is now recorded as `webauthn_login_failed` instead of `login_failed`, so it no longer counts toward account lockout. Anyone holding a pre-auth token for an address could otherwise lock its owner out by asking for a credential id the account does not have.
  - Issuing a WebAuthn challenge now deletes the user's spent and expired challenge rows. Before, every ceremony start left a row behind permanently.
  - OAuth sign-in now refuses an account whose `revoked` flag is set, answering 403 `login_method_disabled`, before claiming or linking it. It was the one sign-in route that did not check the flag.

## 0.24.3

### Patch Changes

- ad44644: The `/oidc/*` provider routes now rate limit each end client on its own, ahead of the existing shared ceilings. Payload writes, signatures and events are counted per client address, which the OpenID Provider service already forwards in `x-seamless-client-ip` and the API honours only alongside that service's token. One client may use a fifth of each shared ceiling (1200 payload writes per model, 600 signatures and 600 events a minute), and IPv6 clients are counted by /56. Calls that carry no client address, such as those from an older provider service, keep the shared ceilings alone, so no provider upgrade is required.

## 0.24.2

### Patch Changes

- 6eab8ee: Conformance mode no longer empties the Apple, Android Key and SafetyNet attestation roots. It installs the attestation roots carried by the loaded conformance statements instead, and keeps the vendor roots when none are loaded. An empty root list made Apple and SafetyNet skip certificate path validation, and `@simplewebauthn/server` 14.1.0 now refuses Android Key attestations outright when it is empty. Production deployments are unaffected: this code runs only in conformance mode.

## 0.24.1

### Patch Changes

- bcaf4f8: Updates the `minimatch` and `glob` versions locked under `sequelize-cli` to releases that fix GHSA-cf2h-pxjq-68xw, GHSA-c859-jr93-m5j4, GHSA-hqmv-qgp3-jx75 and GHSA-qxr8-q827-836c, and the dev-only `cross-spawn` to a fixed release. No code changes.
- 365d482: A user who adds their first passkey or authenticator app can add recovery codes, a phone or another factor in the same sign-in again. Since 0.24.0 the new factor made those routes ask for a step-up that only a factor from before the sign-in can pass, so a new user was stopped between their first passkey and their recovery codes until they signed in again. Only a factor enrolled before the session signed in now makes enrollment ask for a step-up. A factor added during the session is treated like no factor, which needs a sign-in from the last five minutes.
- 9d1ce04: Webhook and audit sink delivery no longer query the database every second on every instance when nothing is configured to deliver to. Since 0.23.0 both loops ran once a second regardless, which kept pooled connections open and a serverless Postgres (Aurora Serverless v2, Neon and similar) from scaling down. Each loop now polls once a second while a webhook endpoint exists or an audit sink is enabled, and every 30 seconds otherwise, with a single read. Creating an endpoint or creating or enabling a sink wakes the loop on that instance at once; other instances pick it up within 30 seconds. Creating the first webhook endpoint starts delivery at the newest event, as before, so no history is replayed.

## 0.24.0

### Minor Changes

- e2bd56e: The audit chain head is protected and can be signed (#595).

  - A new migration adds a trigger to `auth_event_chain_head` that refuses INSERT, DELETE and TRUNCATE, and any change to `seq` or `last_hash` outside the `auth_events` insert trigger, which now runs as SECURITY DEFINER. A role that deletes the newest audit events can no longer move the head back to hide it, so `GET /admin/auth-events/integrity` reports the loss as `head_mismatch`.
  - New optional `AUDIT_CHAIN_KEY`. When set, every audit insert signs the new head with an HMAC under it, and the integrity check fails a head whose signature is missing (`head_unsigned`, a new `reason`) or does not verify (`head_mismatch`). Set it on every instance. The migration signs the head when the key is set while it runs. Otherwise sign it once with `node dist/scripts/sealAuditHead.js`, and again after rotating the key. Production warns at boot while it is unset.
  - The integrity report gains `headSigned`.
  - `docs/security-posture.md` now recommends revoking writes on `auth_event_chain_head` as well, and notes that the retention setting is open to any session, so the DELETE privilege is the control.

- edb274f: Magic links now need a code from the link fragment to sign in, and a requested `redirectUri` must match exactly (#594).

  Breaking, in two places:

  - `redirectUri` on `POST /magic-link` is no longer accepted on its origin alone. With `magic_link_redirect_uris` empty, the only accepted value is the `/verify-magiclink` page on `frontend_url` or a configured origin, spelled exactly with no query. Any other path, such as a mobile landing page, has to be listed in `magic_link_redirect_uris`.
  - The link is now `...?token=<token>#code=<code>`. `GET /magic-link/verify/:token` no longer consumes the link, even on the device that requested it: it always answers `409 confirmation_required`, with a new `sameDevice` boolean. `POST /magic-link/verify/:token/confirm` now requires a JSON body `{ "code": "<code>" }` and answers `400` without it. A wrong code spends the link. Links mailed before the upgrade carry no code and can no longer be completed, so a user with one in flight requests another.

  Clients need to read `code` from the fragment, confirm with it, and confirm without asking when `sameDevice` is true. Release a client that does this before upgrading the API: it keeps working against older API versions, which ignore the body. A caller using external delivery that builds its own URL from `delivery.token` has to switch to `delivery.magicLinkUrl`, which carries the code.

  Run the database migrations: this adds `magic_link_tokens.code_hash`.

- a2e0ae6: The OIDC edge contract is now version 4 (`@seamless-auth/types` 0.41). `/oidc/sign` accepts `grantType: refresh_token` with the sign-in grant it continues in `originGrantType`, and applies the device-grant rules (ADR 0001, D10) to a refresh of a device approval. The client must still hold both grants. An OpenID Provider service on contract 3 refuses to start against this API, so upgrade `@seamless-auth/oidc-provider` together with the API.
- 6b53945: Organization role grants are stricter. Except for an instance `admin:write`, nobody can add a role to their own membership, and a role granted to someone else can only carry permissions the manager holds, and custom claims only if the manager holds that role. Owners are no longer exempt. `PATCH /organizations/:organizationId/members/:userId` answers `403` naming the refused roles, as before.

  Any signed-in user can create an organization and becomes its `owner` and `admin`, so permissions and custom claims mapped onto those built-in roles are available to every user. Move anything that should be granted deliberately to another role. To review grants made before this release, look for `organization_member_updated` audit events whose actor is also the member and whose `rolesAdded` is not empty.

- 74eb8d7: Pre-auth endpoints answer the same way whether or not an account exists.

  - `POST /registration/register` for an address that belongs to a verified account answers as a new, unclaimed sign-up: a different `sub`, a pre-auth token over it, no code sent to the owner and no `delivery` block. A user who already has an account signs in instead. An unverified account is answered as before.
  - Every route that accepts a pre-auth token, and `/registration/register`, is held to `LOGIN_RESPONSE_FLOOR_MS` (default `250`), success or failure. A deployment whose mail or SMS provider is slower than that should raise it.
  - `GET /otp/generate-phone-otp` for an account with no phone answers `200` and sends nothing, instead of `400 Invalid data`, as it already did for a verified account.
  - `GET /magic-link/check` from a device that does not match the request answers `204` instead of `403`.
  - `POST /webauthn/login/finish` answers `401 Authentication failed.` instead of `500` when the assertion fails verification, and refuses PRF output with `400 prf_output_not_allowed` for every subject.
  - The four OTP verify endpoints answer every failure with `401 { "error": "Not allowed" }`.
  - A malformed credential id on `POST /webauthn/login/finish` answers `401` like any other failed assertion.
  - The OTP and magic link rate limits count a request that carries a pre-auth token against the account it names, instead of the address in the request. `/registration/register` and `/login` still count against the address.
  - Magic link refusals that check nothing the caller had to know, such as a redirect URI that is not allowed or a poll from another device, are recorded as `login_suspicious` and no longer count toward sign-in lockout.

- a335f78: Refresh rotation fixes:

  - `DELETE /sessions/:id` and `DELETE /admin/sessions/by-id/:id` revoke the whole chain from the row given, so a session that rotated after it was listed is revoked at its head instead of surviving while the API answers 200 (#592).
  - A rotated refresh token is treated as reuse however long after its rotation it is presented. It used to be answered `401 invalid_refresh_token` once the rotated row's idle window had passed, without revoking the chain. It is now `401 refresh_token_reused` and the chain is revoked (#593).
  - New refresh replay window (#598): for `REFRESH_REPLAY_WINDOW_SECONDS` (default 5, at most 60, `0` disables) after a rotation, the rotated token is answered with the same successor, up to three times, so two adapter instances refreshing at once no longer sign the user out. The response shape is unchanged. Only the immediate predecessor of a live head qualifies. The successor token is stored encrypted on the rotated row and cleared when the window lapses or the chain is revoked.

  Adds a migration for the `rotatedAt`, `replayTokenCiphertext` and `replayCount` session columns.

- 45530a8: With `NODE_ENV=production`, the server now refuses to start when `SEAMLESS_SERVICE_TOKEN` (or the fallback `API_SERVICE_TOKEN`) is shorter than 32 bytes or is a published default or placeholder value, such as `local-development-service-token-not-for-deployment` from `docker-compose.yml` or `GRAB_FROM_SEAMLESS_AUTH_PORTAL_DEV` from the templates (#599). The token is the key that signs service tokens, so a guessable value lets anyone call the API as a trusted adapter. `validateEnvs.sh` applies the same check before migrations run, and `src/config/serviceToken.ts` applies it at boot.

  This is a breaking change for a production deployment that kept one of those values. Before upgrading, set a new token with `openssl rand -base64 48` on the API and on every server adapter that calls it. Development and test runs are unchanged.

- b69feaf: Step-up and factor enrollment are stricter.

  - A step-up only accepts a passkey or TOTP enrolled before the session signed in. One added during the session works from the next sign-in. `/totp/verify-mfa` answers `401 step_up_unavailable` for a TOTP that is too new, and `/step-up/webauthn/start` leaves out passkeys that are too new.
  - Passkey and TOTP enrollment, phone registration and recovery code generation need a fresh step-up (`403 step_up_required`) when the account already has a passkey or TOTP. An account with neither needs a sign-in from the last five minutes, and otherwise gets `403 reauthentication_required`. Recovery sessions are exempt.
  - `DELETE /users/credentials` needs a fresh step-up.

  Clients that add a passkey or TOTP from an existing session should run a step-up when they get `step_up_required`, and ask the user to sign in again when they get `reauthentication_required`.

- fbdecb7: Refusals anyone can produce for free no longer write audit events (#596). A request from a disallowed origin (`403`), a request to an unknown route (`404`), and `POST /refresh` with no token or one that matches no session (`401`) used to each write a hash-chained `request_suspicious` or `refresh_token_failed` row, taking the chain head lock. They are now counted in process, and each instance logs a one-line summary at most once a minute. Responses are unchanged. Expect far fewer `request_suspicious` rows in the trail and the security anomaly view. A refresh token that matches a revoked session is still recorded, now against that session and its user. The stored audit user agent is capped at 512 characters and a refused bearer's recorded route at 256.

### Patch Changes

- 9246f19: A pre-auth token re-minted within an attempt, such as by an OTP resend, now expires when the attempt's first token did, five minutes after `/login` or `/registration/register`. Before, each resend opened a new five-minute window. A user who resends a code late in the window has less time to enter it, and starts again from `/login` once it runs out. Completing an account recovery after its delay always takes a new attempt that proves the channel again.
- e5ad08e: Self-service account recovery codes are stronger and their guesses are counted per account. Email codes are now six letters, like the sign-in code, and phone codes are eight digits. Each account may spend ten wrong recovery codes per channel in any 24 hours, counted across every `/recovery/start` and kept in the database. Once the budget is spent, `/recovery/start` sends no code and `/recovery/verify` checks none until the oldest wrong code is 24 hours old. Both answer as they otherwise would (`200` and `401 invalid_recovery_code`). The budget is separate for each channel and does not affect sign-in lockout or recovery codes. If it cannot be read, the channel is treated as spent.
- 564a023: A recovery session now runs the `post_login` and `pre_token` login hooks when its restriction lifts, after the user enrolls a passkey or authenticator app. The `pre_token` claims are kept on the session from then on. If a hook refuses, `POST /webauthn/register/finish` and `POST /totp/enroll/verify` answer 403 `login_denied` or 503 `login_hook_unavailable`, and the recovery session is revoked. The new factor is kept, so the user signs in with it, and that sign-in runs the hooks. Break-glass administrators still skip the hooks.
- a2e0ae6: Session exchange tokens are now signed only for a sign-in. `/oidc/sign` ties each `session:exchange` token to the authorization or device code the edge consumed in the same token request, signs at most one token per code, and refuses a token whose reported grant does not match that code. A refresh grant consumes no code, so it can no longer mint a session exchange token, whatever grant type the edge reports. Session exchange clients are no longer served the `refresh_token` grant, whatever their stored grant list says, and `/oidc/sign` refuses refresh grant tokens for them.
- 5902e00: Syslog audit sinks are available (#586). Creating or updating a syslog sink no longer returns a 400. Records go over RFC 5424 on TLS with octet counting, and carry `seq` and `hash` in the structured data element `seamless@67592`, under the Fells Code IANA Private Enterprise Number 67592. Key collector parsing rules on that SD-ID.
- cc2a474: A `system_config` change now takes effect on every instance within about a second, not only on the instance that took the write (#597). Each instance used to cache config for five minutes, so disabling a login method, removing an OAuth provider or turning on `phishing_resistant_only` could stay ineffective on the other replicas for that long. Each instance now compares a hash of the stored rows with its cached copy at most once a second and reloads when they differ. Direct database edits are picked up the same way. If that check cannot reach the database, the config read fails instead of serving a copy it cannot show is current.

## 0.23.0

### Minor Changes

- ac82c6b: Stream audit events to a SIEM (ADR 0005, #420).

  - Admin API under `/admin/audit-sinks`: create, update, disable and delete sinks, and send a test record. Every write takes step-up and is audited as `admin_audit_sink_created`, `admin_audit_sink_updated` or `admin_audit_sink_deleted`.
  - OTLP/HTTP with JSON encoding to `<endpoint>/v1/logs`. Syslog (RFC 5424 over TLS, octet counted) arrives in 0.23.1: creating or updating a syslog sink is refused with a 400 until its structured data ID carries the Fells Code IANA enterprise number (#586).
  - Every record carries the event's `seamless-auth-events/1` export line, so the hash chain verifies downstream as an export does.
  - Each sink has its own cursor and retries until its collector takes the events, backing off to one minute. There is no dead letter: a sink reports how far behind the chain head it is.
  - Credentials are never stored. A sink names env vars ending `_AUDIT_SINK_SECRET`, read at send time.
  - Audit retention no longer deletes events a sink has yet to deliver.

- bcab4d1: Back-channel logout now reaches an application whose grant ends while the first-party session goes on (#543). When the provider service deletes a `Grant` (the user chooses "only sign out of this app", or the grant is revoked), the API sends that application a logout token for the `sid` it was given, with the same sender and the same `oidc_backchannel_logout_sent` and `oidc_backchannel_logout_failed` events as a session logout. Other applications on the session are not told, and nothing is sent while another live grant still signs the application in on that session. Applications that register a `backchannel_logout_uri` should expect a logout token for a partial logout as well as a full one.
- 48bafad: Add static custom claims (ADR 0005, #417).

  - Admin API under `/admin/custom-claims`: list every source with the reserved names, prefixes and budget, and read, replace or delete the set for an instance role, an organization role or an OpenID Provider client. Writes take step-up and are audited by claim name, never value.
  - A set is refused when it uses a reserved name or prefix, a name outside `^[a-z][a-z0-9_]{0,63}$`, a value nested deeper than 3, or more than 1 KiB. The role or client must exist.
  - First-party access tokens now carry the claims of the user's instance roles, then of their roles in the active organization (only while the membership exists), then the session's `pre_token` hook claims, a later source winning per name. Roles of one kind apply in name order. Recovery tokens carry none.
  - OpenID Provider client sets are stored and served here, and applied by the provider in a later release.
  - Permission claims and custom claims now share one 1 KiB token budget (`AUTHORIZATION_CLAIMS_BUDGET_BYTES`, replacing `PERMISSION_CLAIMS_BUDGET_BYTES`), so the server adapter's cookie holds the worst case. When both do not fit, permissions give way first and are replaced with `permissions_omitted: true`, as before. Only when the custom claims do not fit even beside that marker are they all dropped, and the mint writes `custom_claims_omitted`. Nothing is trimmed. This is a behavior change: a token with custom claims can now carry `permissions_omitted` at a smaller permission set than before.
  - Retiring an instance role, deleting an organization role, or deleting an OpenID Provider application deletes its custom claims, so adding the name back does not restore them.
  - New audit events `admin_custom_claims_updated`, `admin_custom_claims_deleted` and `custom_claims_omitted`.

- bcab4d1: `GET /oidc/payloads/DeviceCode/:id` now returns a device code for 10 minutes after it expires, with its `exp`, instead of 404, and the purge job keeps it that long (#542). The provider service hands that record to its library, which answers a client polling with an expired code `expired_token` (RFC 8628 section 3.5) rather than `invalid_grant`. A code that never existed, one past that window, the by-user-code lookup and every other model still answer 404 once expired, and an expired code can never be consumed.
- bcab4d1: External delivery now requires the service token in `x-seamless-service-token` to carry subject `seamless-auth-external-delivery` (#556). Any other valid service token, such as an adapter's proxy token, no longer unlocks codes, links or account notices in the response; the API sends them through its own transport instead. The Node, Go, Python and Rust adapters already sign their delivery requests with that subject, so adopters on current adapters need no change. A caller that hand-mints its own service token for external delivery must set `sub` to `seamless-auth-external-delivery`.
- fe012cb: Add `post_login` and `pre_token` login hooks (ADR 0005, #419).

  - Admin API under `/admin/login-hooks/:trigger`: create or replace, read, delete, rotate the signing secret (24 hour overlap), send a test call, and list invocations (kept 30 days). Every write takes step-up and is audited.
  - Calls are signed like webhooks, with the invocation id as `webhook-id`, and carry the user, method, organization and request IP and user agent. They never carry a token, code or secret. One attempt, 2 seconds by default and 5 at most.
  - `post_login` runs once the factor is proven and before the session exists, and may deny. `pre_token` runs for a new session and on organization switch, and may add claims or deny. Its claims are kept on the session, copied on refresh and to an exchanged session, and dropped when the user leaves the organization they were decided for. Reserved claim names are stripped and audited; the rest are held to 1 KiB.
  - Break-glass administrators and recovery sessions never call a hook.
  - Contract change: sign-in completion routes and `POST /organizations/:id/switch` can now answer 403 `{ "error": "login_denied", "message"?: "<the hook's userMessage>" }` when a hook denies, and 503 `{ "error": "login_hook_unavailable" }` when a hook set to fail closed times out, answers other than 2xx, or returns a body that does not parse or fit the budget. The hook's `reason` is audited and never returned.
  - Access tokens can carry `pre_token` claims beside the existing ones. They can never replace a reserved claim.
  - New audit events `login_hook_success`, `login_hook_denied`, `login_hook_failed`, `login_hook_claims_stripped`, `admin_login_hook_set`, `admin_login_hook_deleted` and `admin_login_hook_secret_rotated`.
  - `CALLOUT_SECRET_ENCRYPTION_KEY` is now required in production once a login hook exists, as it is for webhooks.

- 25c4cc6: Application notice text can no longer carry its own links (#554). `POST /applications/account-notices` refuses with `400` a `text` that contains a URL, a `www.` address, a domain name or an email address, since mail and SMS clients turn all of them into links; `actionUrl`, checked against the application's origins, is the only link a notice carries. The `Sent by <application> through <instance>.` attribution is now the first line of the message, ahead of the text, rather than a footer the text could imitate. Adapters that render notices from external delivery receive the new layout in `text`.
- f82ec0c: A confidential OpenID Provider application can send account notices for the public applications it acts for (ADR 0002, N4 and N5). An admin links them with `PUT /admin/applications/:id/links/:linkedId`, lists links with `GET /admin/applications/:id/links` and removes one with `DELETE`, each write with step-up and audited as `admin_oidc_application_link_added` or `admin_oidc_application_link_removed`. A link needs a confidential acting application and a different public linked one, both first-party or both third-party. `POST /applications/account-notices` takes an optional `clientId`: the caller must be linked to it, the grant check uses it and the template names it, and a client the caller is not linked to answers the same `404 notice_unknown_user` as an unknown user. Applications gain `noticeActionOrigins`, bare `https` origins that a notice's action link may point at besides the `https` redirect origins, and every application response lists `noticeActionOrigins`, `links` and `linkedFrom`. A new migration adds the `oidc_client_links` table and the column. ADR 0001 D14 is amended to match.
- bed4994: A backend can authorize per organization from the access token alone (#416, ADR 0004). Inside an active organization, tokens gain `org_roles` and `org_permissions` beside `org_id`, and `GET /users/me` and `GET /users/me/permissions` report the same. Organization roles never appear in `roles`, so a guard on `admin` does not pass for an organization admin. Organization roles are now a catalogue, managed with `POST /admin/organization-roles` and `PATCH` and `DELETE /admin/organization-roles/:roleName`, listed by `GET /admin/roles`, and mapped to permissions with `PUT /admin/roles/organization/:roleName/permissions`. A new migration seeds it with the built-in `owner`, `admin` and `member` and every value memberships already hold, and rewrites no membership. **Behavior changes:** assigning a role outside the catalogue now answers 400. `PATCH /organizations/:id/members/:userId` now needs step-up. Only an owner or an instance `admin:write` can grant or remove `owner`, or remove an owner from an organization, and any other manager can only grant a role whose permissions they hold, so an organization admin can no longer make themselves owner. Adding, changing and removing members is audited as `organization_member_added`, `organization_member_updated` and `organization_member_removed`, and a refused change as `organization_member_role_grant_refused`. **Fixes:** removing a member now reaches the token. Previously every refresh copied `org_id` from the session until it ended. Now the next token drops the organization claims and the session stops naming the organization. Recovery tokens carry no organization claims.
- 25c4cc6: Passkey hardware assurance now comes from the registered credential rather than the assertion (#552). Sign-in and step-up refuse an assertion whose backup eligibility flag differs from the one stored at registration (`401`, audited as `webauthn_login_failed` or `step_up_failed` with reason `Backup eligibility differs from registration`). A passkey counts as device-bound, and earns `acr=phrh` and `amr=hwk`, only when it was registered device-bound with attestation verified against the FIDO Metadata Service. Deployments that use the default `none` attestation, and credentials registered before attestation was recorded, now get `phr` and `swk` instead of `phrh` and `hwk`.
- da66738: Roles can now grant permissions, and access tokens carry them (#415, ADR 0004). An admin manages the catalogue with `GET` and `POST /admin/permissions` and `PATCH` and `DELETE /admin/permissions/:permissionName`, reads roles with `GET /admin/roles`, and replaces what a role grants with `PUT /admin/roles/:kind/:roleName/permissions`. Each write needs step-up and is audited. Deleting a permission a role still grants answers 409 with those roles. Instance roles stay in `available_roles`, and removing one also removes its mappings, so adding the name back later does not restore old grants. Access tokens gain a `permissions` claim, matched exactly with no wildcards or implied grants, which is empty on a recovery session. When the permission claims would pass 1 KiB, which keeps an adapter's session cookie under the browser limit, the token instead carries `permissions_omitted: true` and a guard reads `GET /users/me/permissions`, which answers from the database on every call. `GET /users/me` gains `user.permissions`. Changes reach a token when it is next issued, within the access token lifetime. New migration adds the `permissions` and `role_permissions` tables.
- 1bbeeff: Let OpenID Provider tokens carry roles, permissions and custom claims (seamless-auth-oidc-provider#47).

  - `GET /oidc/accounts/:id` now returns the ADR 0004 permission claims (`permissions`, `org_roles`, `org_permissions`, or `permissions_omitted`) and `customClaims`, computed for the session and client the lookup names, with the same shared 1 KiB budget as a first-party token. An omission writes `custom_claims_omitted` with the client id.
  - Custom claims for a provider token add the client's `oidc_client` set after the instance and organization role sets and before the session's `pre_token` hook claims.
  - `org_id` for a provider token is now the session's active organization, while the user is still a member, instead of the user's oldest membership. This is a behavior change for provider clients that read `org_id`.
  - `/oidc/sign` signs these claims only with the values it computes again for that session and client. A different value, a custom claim name it did not compute, or a permission or custom claim set carried in part is refused with the new code `claims_mismatch` (403), which the provider answers by reading the account again and retrying once. A reserved or unlisted name is still `malformed_signing_input`. Client credentials tokens still carry none of them.

- 2f1c3db: `GET /system-config/public` can now tell a native admin tool how to sign in through the OpenID Provider (ADR 0003). A new system config key, `oidc_cli_client_id` (seeded from `OIDC_CLI_CLIENT_ID`, or set through `PATCH /system-config/admin`), names the application. The response gains an optional `oidcProvider: { issuer, cliClientId }`, present only when the provider is on, the issuer and key are set, and that application is active and eligible for session exchange with it turned on. Setting the key to an unknown or ineligible application answers 400; later disabling the application or turning its exchange off makes the advertisement disappear. Also fixes `PATCH /system-config/admin` answering 500 when it set a nullable key such as `oidc_issuer`, `hosted_ui` or `max_concurrent_sessions` to `null`: the row is now removed, which reads back as `null`. No migration is needed. Needs the `@seamless-auth/types` release that adds these fields.
- 25c4cc6: Owner notices that a delivery-owning adapter does not advertise are now sent directly instead of dropped (#557). Under external delivery with a service token, a notice whose kind is missing from `x-seamless-auth-delivery-kinds` (for example the SMS notice on `/recovery/verify` when the adapter lists only `account_notice_email`) goes out through the API's own email or SMS transport when one is configured, and is recorded as `sent` or `failed` rather than `not_sent_external_delivery`. The same applies to the recovery completed and recovery code used notices and to `POST /applications/account-notices`. A recovery that previously answered `503 recovery_notice_failed` for an adapter listing no notice kinds now proceeds when the API can notify the owner itself. Admin identity-change notices are unchanged.
- 52ff3c3: A first-party native client signed in through the OpenID Provider can now reach the admin API, by exchanging the sign-in for a first-party session of its own (ADR 0003). An admin turns `sessionExchangeEnabled` on for a first-party public native application, with step-up, audited as `admin_oidc_application_session_exchange_updated`. Such a client can ask for a 60 second access token for `<oidc_issuer>/seamless` with the single scope `session:exchange`, and `/oidc/sign` records each one. `POST /sessions/exchange` (`adapter: false`, RFC 8693 parameter names) consumes that token once and returns the `/refresh` body plus `issued_token_type`, for a new session linked to the provider sign-in. A second presentation answers `400 invalid_request` with `token_already_used` and revokes the session the first one created, audited as `session_exchange_replayed`. A successful exchange is audited as `session_exchanged`.

  The new session has its own refresh chain and step-up state, ends whenever its parent ends, never outlives it, and refreshing it counts as activity on the parent. It copies the parent's auth context and step-up for an authorization code grant, and nothing for a device grant. A device-grant session answers `403 step_up_required` until it has a fresh step-up, on every route behind `requireAdmin` and every `/organizations` route except `POST /organizations/:id/switch`, reads included, and on `/totp/enroll/*`, `/totp/disable`, `/webauthn/register/*`, `POST /recovery-codes`, `DELETE /users/credentials`, `/registration/phone`, `/registration/phone/verify` and `DELETE /recovery/requests/:id`, so a device sign-in with no TOTP cannot enroll one and the user does it from a browser. It can step up with TOTP or a real passkey assertion on the relying party's domain. OpenAPI now documents this 403 on those routes and on admin reads. It does not count against `max_concurrent_sessions`. Disabling or deleting the application, or turning the flag off, revokes the sessions it exchanged for. Session responses gain `parentSessionId`, `exchangeClientId` and `exchangeGrantType` on such a session, and application responses gain `sessionExchangeEnabled`. A new migration adds the columns. ADR 0001 D11 is amended to match.

- 312e426: Add signed, retried webhooks (ADR 0005, #418).

  - Admin API under `/admin/webhooks` and `/admin/webhook-deliveries`: create, update, disable and delete endpoints, rotate the signing secret (the old one signs beside the new one for 24 hours), send a test event, list deliveries with a dead letter filter, and redeliver. Every write takes step-up and is audited.
  - Payloads are signed with the Standard Webhooks scheme (`webhook-id`, `webhook-timestamp`, `webhook-signature`), so any Standard Webhooks verifier checks them.
  - Events are built from committed audit rows, retried eight times over just under 42 hours, then dead-lettered. An endpoint that answers 410, or fails every delivery for three days, is disabled. Deliveries for a disabled endpoint are held, and turning it back on sends what it missed, up to the 30 days deliveries are kept.
  - Every callout to an adopter URL refuses link-local, multicast and the API's own host, never follows redirects, and in production refuses private addresses unless the host is listed in the new `CALLOUT_PRIVATE_HOSTS`.
  - New env var `CALLOUT_SECRET_ENCRYPTION_KEY` encrypts stored signing secrets. Production requires it once a webhook exists.
  - New audit event `session_created`, written once per completed sign-in. Deleting a passkey is now audited as `credentials_deleted`, and passkey registration names the credential.

- 25c4cc6: `third_party_clients_enabled` now gates existing third-party OpenID Provider clients, not only creating and updating them (#555). While it is off, a client that is not first-party is treated like a disabled one: `/oidc/clients/:id` answers `404`, its shared secret does not verify, `/oidc/sign` refuses with `client_inactive`, its notice tokens are refused and back-channel logout skips it. An instance that turned the flag off after registering third-party clients stops serving them on upgrade; turn the flag back on, or mark the applications first-party, to keep them working.

### Patch Changes

- e7d4e1e: The Docker image now bundles admin console v0.14.0 at `/console`, up from v0.12.0. It adds the Roles page for permissions and organization roles (v0.13.0), and the Webhooks, Login hooks, Custom claims and Audit streaming pages under Integrations (v0.14.0).
- 25c4cc6: Two hardening fixes from #556. Every API response now carries `Cache-Control: no-store` unless its route sets its own caching (the JWKS and the admin dashboard's hashed assets do), so tokens, client secrets from create and rotate, recovery codes and delivery payloads are never stored by a cache. Provider requests (OAuth token, userinfo and discovery, and back-channel logout) now go through the address guard in every mode: outside production, `http` and private or loopback addresses are still allowed, but link-local `169.254.0.0/16` and unspecified `0.0.0.0/8` addresses are refused whether named directly or reached through DNS.
- 25c4cc6: The per-user limit on `POST /applications/account-notices` now folds the `userId` to lower case before counting (#553). Upper-case variants of one UUID no longer each get their own allowance of 10 notices an hour.
- 1400b20: A failed OAuth start now says why. The `oauth_login_failed` event with reason `start_failed` carries a `detail` of `redirect_not_allowed` or `provider_unusable`, and the error is logged. A refused redirect is logged by scheme and host only. The answer to the client is unchanged.
- 5b1707a: Starting the server no longer rewrites an env-backed `system_config` row, or warns that an admin change is being reverted, when the stored value only orders its keys differently. Postgres JSONB does not keep key order, so object values such as `lockout_policy` and `flow_rate_limits` looked changed on every boot.

## 0.22.0

### Minor Changes

- ffa34ca: The API now owns which sessions a provider sign-in was made on. The provider service binds a session to a client with `POST /oidc/sessions/:id/bind`, presenting the user's own access token for that session, and the API answers account and auth context lookups, signs provider tokens, and accepts a session revoke only for bound sessions. Account notices need the same binding. Device-flow tokens no longer carry `amr` or `auth_time`, as they already did not carry `acr`.

  This raises the provider service contract to version 3, so `seamless-auth-oidc-provider` must be upgraded with the API. Sessions signed in to provider clients before the upgrade need to sign in again to get new provider tokens.

## 0.21.1

### Patch Changes

- a4ffb66: Depend on `@seamless-auth/messaging`, `@seamless-auth/messaging-aws` and `@seamless-auth/messaging-twilio` 0.3. Direct email delivery now sends through SES v2. The IAM action is still `ses:SendEmail`, so deployments need no policy change.

## 0.21.0

### Minor Changes

- e411189: Add `POST /applications/account-notices`, so a registered application can tell one of its users something on their verified channels without holding their email or phone. It takes a client credentials token for the built-in `<oidc_issuer>/seamless` resource with scope `notices:send`, which an application can get only after an admin enables notices for it. A notice goes only to a user who holds a grant with that application, as plain text inside a fixed template naming the application and the instance, and an action link must be on one of the application's registered https redirect origins. It is rate limited per application and per user, and writes an `oidc_account_notice_sent` or `oidc_account_notice_failed` auth event. A caller that owns delivery gets `account_notice_email` / `account_notice_sms` payloads back, as on the account recovery routes. A resource can no longer be created with the built-in identifier.
- d396167: `GET /oidc/config` returns `hostedUi`, the `hosted_ui` branding from system config, when one is set, so the OpenID Provider service brands its hosted login and consent pages from the API. Admins set and clear it through `PATCH /system-config/admin` (admin write, step-up required), which validates it against `@seamless-auth/types` and refreshes the cached config. Branding values are validated tightly because the hosted pages serve them under a strict nonce CSP: hex colors only, an https `logoUrl` with no credentials, quotes, parentheses, spaces or semicolons, and a font stack of plain or single-quoted font names.
- 1c92e4b: Configure an inbound OAuth provider from its issuer. A provider with `issuer` set may leave out `authorizationUrl`, `tokenUrl`, `userInfoUrl` and `jwksUri`, and any it leaves out is read from the issuer's `/.well-known/openid-configuration` when the provider is used, cached for an hour. So a provider can be added with just an issuer, client id and client secret env. Endpoints the provider does configure are kept. The document's issuer must match the configured one, and the endpoints it names are held to the same policy as typed ones. The fetch follows the same rules as every other provider call (https and public addresses only in production, no redirects), with a 5 second timeout and a 64 KiB cap. The URL fetched is always the stored issuer's, never one taken from a request. `POST /system-config/oauth-providers/:id/discovery` reads the document again now, drops the provider's cached signing keys, and answers with the provider as sign-in will use it. A provider without an issuer still needs all three endpoints.
- dc324fa: Adds admin management of OpenID Provider applications (clients) under `/admin/applications` (ADR 0001, D6, D10, D12). Reads need `admin:read`; every write needs `admin:write` and a fresh step-up, and writes an `admin_oidc_application_*` auth event. The routes are access passthroughs in the adapter manifest.

  - `GET`, `POST /admin/applications`, and `GET`, `PATCH`, `DELETE /admin/applications/:id`. Deleting an application also deletes its resource grants and every provider grant, code and token issued to it. `disabled: true` keeps the settings but stops sign-in and tokens.
  - `POST /admin/applications/:id/secret` issues or rotates a shared secret, shown once and stored only as an HMAC. `PUT /admin/applications/:id/keys` registers a `private_key_jwt` client's JWKS or JWKS URI.
  - Insecure settings cannot be created (#410), checked on create and on the merged result of every update. Public clients authenticate with PKCE alone and hold no secret, keys or `client_credentials`. Confidential clients default to `private_key_jwt`. Redirects follow RFC 8252 (#508): exact `https`, `http` only on `127.0.0.1` or `[::1]` with any port at request time, private-use schemes in reverse domain form, and never `localhost`. Shared secrets need `allow_client_secrets`, third-party clients need `third_party_clients_enabled`, and the device grant is first-party only.
  - Client metadata served to the provider service no longer reports a `localhost` redirect as native, since one cannot be registered.
  - New `hosted_ui` system config key (seeded from `OIDC_HOSTED_UI`, default `null`) for the hosted pages' branding.

- 229cfa8: `POST /oidc/payloads/:model/:id/consume` now answers `200 { consumed }` instead of `204` (`@seamless-auth/types` 0.34.0). It sets `consumedAt` in one conditional statement, and `consumed` is true only for the call that set it. Two concurrent refreshes with the same refresh token used to both pass the `consumedAt ??=` check and both rotate. Now exactly one wins, and the provider service treats the other as reuse. An expired record is never consumed.
- ec5bfd8: Send OpenID Back-Channel Logout 1.0 logout tokens when a first-party session behind a provider sign-in ends. When the provider service stores a provider session, the API records the `sid` each client got, for clients the session holds a grant for, under a model the provider service cannot read or delete. When the session ends, each client with a `backchannelLogoutUri` gets a `logout+jwt` token (`iss`, `aud`, `iat`, `exp`, `jti`, `sub`, `sid`, `events`) signed with the active provider key, posted with the same destination rules as inbound OAuth providers. `POST /oidc/sessions/:id/revoke` (RP-initiated logout) sends before it answers. `/logout` and `/logout/all` start a sweep straight away, and a 30 second sweep catches every other way a session ends (admin revoke, eviction, chain revocation, the sign-out-everywhere cutoff). Each client is told once per session, even across instances. New auth events `oidc_backchannel_logout_sent` and `oidc_backchannel_logout_failed`. Client metadata for the provider service now sets `backchannel_logout_session_required` whenever a back-channel URI is set, so ID tokens carry the `sid` the logout token names.
- 564e901: OpenID Provider applications gain `pkceRequired`, `true` by default and for every existing application. An admin can set it to `false` on a confidential client only (RFC 9700 section 2.1.1), through `POST` or `PATCH /admin/applications`. A public client is refused. The provider service then receives `urn:seamless:pkce_required: false` for that client and requires `nonce` in place of PKCE whenever it asks for an ID token. Applications also gain `nonceRequired`, `true` by default, which can be turned off only once `pkceRequired` is `false`; the provider service then receives `urn:seamless:nonce_required: false` and accepts code requests with neither. Each change is recorded as `admin_oidc_application_pkce_updated` or `admin_oidc_application_nonce_updated`. ADR 0001 D1 is amended to match.
- 471d3d7: Add `GET /oidc/clients/:id/resources` for the OpenID Provider service: the resources an active application may get access tokens for, each with the scopes it is allowed there (narrowed to what the resource declares) and the resource's access token lifetime. The provider service uses it to issue RFC 9068 JWT access tokens whose `aud` is the resource (RFC 8707). It lists the built-in `<oidc_issuer>/seamless` resource with `notices:send` for an application with notices enabled, so the provider can issue the client credentials token `POST /applications/account-notices` takes. `/oidc/sign` checks the same list. Needs `@seamless-auth/types` with `OidcEdgeRoutes.clientResources`.
- 564e901: Client metadata for the OpenID Provider service now carries an application's `accessTokenTtlSeconds`, `idTokenTtlSeconds` and `refreshTokenTtlSeconds` as `urn:seamless:access_token_ttl`, `urn:seamless:id_token_ttl` and `urn:seamless:refresh_token_ttl` (`@seamless-auth/types` 0.34.0). They were stored and editable through the admin routes but never reached the provider, so they had no effect. Unset values are left out and the provider's defaults apply.
- e1e59e1: `POST /oidc/sign` now needs `grantType` on every user token (`@seamless-auth/types` 0.34.0, edge contract version 2) and checks it against the client. A device-code token is signed only for a first-party client with `deviceFlowEnabled`, and never with `acr`, so a device approval cannot lend the approving session's phishing-resistant assurance to whoever holds the device (ADR 0001, D10). An authorization-code token needs the client to have that grant. Client metadata for the provider service lists the device grant only for a first-party client with the flag on, whatever the stored grant list says.
- bb97235: Adds the API side of the OpenID Provider service (ADR 0001): service-token routes under `/oidc/*` for fells-code/seamless-auth-oidc-provider, and the tables they use.

  - `/oidc/payloads/*` stores every `oidc-provider` model in the new `oidc_payloads` table. A record tied to a session that is no longer live reads as absent, so any revocation ends provider access at once. Replay detection inserts only if absent, in one statement.
  - `POST /oidc/sign` signs provider tokens with the separate `OIDC_JWKS_*` key set, and only for a live session holding a provider grant for that client, with the `acr`, `amr` and `auth_time` that session earned, identity claims equal to the account's own, no claims outside what the library issues, an audience the client may use (never the API or the provider itself) and the active key. `GET /oidc/jwks` publishes the public keys. The server refuses provider keys that reuse a first-party signing key.
  - `GET /oidc/accounts/:id` and `GET /oidc/sessions/:id/auth-context` take the calling `clientId` (and, for accounts, the `sessionId`) and answer only for a live session holding a provider grant for that client, the same binding `/oidc/sign` applies.
  - Each provider token signed for a session counts as activity on it, so an app refreshing its tokens keeps the session's idle expiry moving. The absolute lifetime (`refresh_token_ttl`) still bounds it.
  - `GET /oidc/clients/:id`, `POST /oidc/clients/:id/verify-secret`, `GET /oidc/accounts/:id`, `GET /oidc/sessions/:id/auth-context`, `POST /oidc/sessions/:id/revoke`, `POST /oidc/events` and `GET /oidc/config` complete the contract from `@seamless-auth/types` 0.34.0.
  - The provider service gets its own service token secret, `SEAMLESS_OIDC_SERVICE_TOKEN`, which must differ from `SEAMLESS_SERVICE_TOKEN` (the server refuses to start otherwise). Every `/oidc/*` route answers only that token, and an adapter's token gets 401. Elsewhere it is honoured only for the trusted client context headers, and external delivery refuses it.
  - Every `/oidc/*` route answers 404 while the new `oidc_provider_enabled` system config key is off, which is the default. The server refuses to turn it on, through the admin API or the environment, unless `SEAMLESS_OIDC_SERVICE_TOKEN` is set, `oidc_issuer` is https, differs from `ISSUER`, sits under `rpid`, and the provider keys are present.
  - New tables `oidc_payloads`, `oidc_clients`, `oidc_resources` and `oidc_client_resources`, and new `sessions` columns `authMethods` and `authTime`. Sign-in now records the method that proved the user (with the passkey's backup state and user verification), and a refresh carries it forward.
  - New system config keys and environment variables: `oidc_provider_enabled` (`OIDC_PROVIDER_ENABLED`), `oidc_issuer` (`OIDC_ISSUER`), `allow_client_secrets` (`OIDC_ALLOW_CLIENT_SECRETS`) and `third_party_clients_enabled` (`OIDC_THIRD_PARTY_CLIENTS_ENABLED`). New `oidc_*` auth event types.

  Run the migrations before deploying. Nothing changes for a deployment that leaves the provider off. Requires `@seamless-auth/types` 0.34.0.

- 286ede7: Adds admin management of OpenID Provider resources and scopes (#509, ADR 0001 D5 and D11). Reads need `admin:read`; every write needs `admin:write` and a fresh step-up, and is audited.

  - `GET`, `POST /admin/resources`, and `GET`, `PATCH`, `DELETE /admin/resources/:id`. A resource's identifier is the `aud` of its access tokens, cannot change, and cannot be the API `ISSUER` or `oidc_issuer`. It declares its scopes; the OpenID Connect scopes and `seamless` are reserved. Dropping a scope removes it from every application, and deleting a resource removes it from every application.
  - `GET` and `PUT /admin/applications/:id/resources` read and replace the resources and scopes an application may use. Each scope must be one the resource declares. These are the rows `POST /oidc/sign` checks before signing a resource access token.
  - New `admin_oidc_resource_created`, `admin_oidc_resource_updated`, `admin_oidc_resource_deleted` and `admin_oidc_application_resources_updated` auth events.

- 73f445b: Step-up now counts as an authentication for the OpenID Provider. A passkey step-up (`/step-up/webauthn/finish`) or a TOTP step-up (`/totp/verify-mfa`) adds its method to the session's `authMethods` (a passkey with its device binding and user verification) so `acr` and `amr` reflect it. `authTime` moves to the step-up only when the step-up alone earns at least the session's `acr`, so a TOTP step-up on a passkey session cannot make the passkey's `acr` look recent. A repeated method replaces its earlier record rather than adding another. `GET /oidc/sessions/:id/auth-context` now reports the current row of the session's refresh chain, which is where step-up records and what `/oidc/sign` checks, so a session refreshed before stepping up reports the step-up too.

### Patch Changes

- f3159a3: The console at `/console` is admin dashboard v0.12.0, with the Applications, Resources, OpenID Provider and Hosted Page Branding screens.
- cbed2cc: Update `follow-redirects` to 1.16.2 for GHSA-mrwp-f3q8-3g9p (high), which the production dependency audit in CI now fails on.
- cad9522: Pin `glob` to 14.0.3 and `minimatch` to 11.0.3 through npm overrides for GHSA-3g3m-2fjr-6pw4 and GHSA-g3hv-75wg-m249 (both moderate). The production dependency audit is now clean. `@redocly/openapi-core` 1.x, used only by the OpenAPI type generator, keeps `minimatch` 5.1.9 because it calls the old default export, so that one dev-only finding remains until `openapi-typescript` moves to `@redocly/openapi-core` 2.
- 3c25cac: A replayed inbound OAuth `state` is now refused by every instance, not only the one that first consumed it. The replay record moved from process memory into the `oidc_payloads` table (model `OAuthStateReplay`), written only if absent in one statement and kept until the state expires ten minutes after it was issued. OAuth callbacks no longer need sticky routing behind a load balancer. If the database is unreachable the callback fails rather than skipping the check.

  A state with anything after its signature (a third `.` segment) is now refused. Before, the extra segment was ignored by verification but changed the replay key, so the same signed state could be presented again with a different suffix. The replay key is now the state's verified signature.

- 4d7ce5c: Bind provider lookups and signatures to the grant for the asking client, even when one session has signed in to several clients. The check used to read one grant for the session and compare its client, so a session signed in to two apps could be refused for one of them.
- 9495662: Depend on `@seamless-auth/types` `^0.34.0`, the stable release, instead of the 0.34.0 prerelease.

## 0.20.0

### Minor Changes

- baa7dbc: Self-service account recovery through a verified email or phone, with a delay and notices (#399).

  - `POST /recovery/start` sends a six-digit code to the verified address on the chosen channel, answering the same whether or not the account has one. `POST /recovery/verify` opens the request, which completes only after `account_recovery.delay`, and tells the account's verified email and phone how to cancel it. `GET /recovery/status` reports `pending`, `ready`, `cancelled` or `completed`.
  - `POST /recovery/cancel` takes the token from the notice's link and needs no session. `POST /recovery/complete` on a ready request signs out every session and issues a restricted recovery session.
  - A user returning after the delay resumes the request on a new attempt by verifying a fresh code on the same channel.
  - Off by default (`ACCOUNT_RECOVERY`). Not blocked by account lockout; five wrong codes void a request. `GET /system-config/public` reports `accountRecovery`.
  - Using a recovery code now notifies the account's verified email and phone.
  - Migration: new `account_recovery_requests` table.

  See docs/account-recovery.md.

  Self-service recovery is unavailable in `phishing_resistant_only` mode, since it proves only an address; `GET /system-config/public` reports `accountRecovery: false` there. Cancelling an open request always works.

- c9f4a6c: Admin writes require a fresh step-up on the calling session (#437).

  System config and OAuth provider writes, user create, import, update and delete, admin session revocation, organization admin writes and provider retirement, and `POST /organizations/{organizationId}/members` now run `requireStepUp()` after the admin role check, as device replacement and the audit export already did. Without a WebAuthn or TOTP step-up in the last five minutes they answer `403` with `error: "step_up_required"` and the session's step-up status. Each route documents that `403` in `openapi.json`. Admin reads and enrollment invites are unchanged.

  Breaking for scripts and clients that call these routes with a plain admin access token: step up first (`POST /totp/verify-mfa` or `/step-up/webauthn/*` on the same session), then retry. The admin console already steps up before these writes, except organization create and update, which need a console update to prompt first. The CLI's admin write commands fail with a permission error until it learns to step up.

  `DELETE /users/delete` (a user deleting their own account) needs a fresh step-up too. An account with no passkey or TOTP cannot step up, so it can only be deleted by an administrator.

- 4256967: Break-glass admin accounts that no sign-in policy can lock out (#401).

  - New `BREAK_GLASS_EMAILS` (comma separated, matched case-insensitively). A listed account that holds a role satisfying `admin:write` is exempt from `login_methods`, `phishing_resistant_only`, `passkey_login_fallback_enabled` and `recovery_codes.enabled` for its own sign-in, and from `authenticator_policy` when it enrolls a passkey. A listed address without the role gets no exemption, and boot logs how many listed entries are not admin accounts.
  - A break-glass account still needs a strong factor: a passkey, TOTP or a recovery code. Email OTP, SMS OTP, magic links and OAuth are refused for it (`403 login_method_disabled`) even where they are enabled for everyone else, and session issuance refuses them as a backstop. Lockout still applies to its TOTP.
  - `/login` adds a break-glass account's passkey when `login_methods` leaves passkeys out, and lets one holding only TOTP or recovery codes continue where it would otherwise be answered as a decoy. Its `loginMethods` is otherwise shaped like any account's, so it can list methods the account is then refused.
  - Every sign-in that relied on the exemption records a new `break_glass_sign_in` auth event with `severity: "high"` in its metadata and emails a notice to every admin account with a verified email.

  See the Break-glass admin section of docs/admin-operations.md.

  A passkey a break-glass admin enrolls outside the authenticator policy is announced like a waived sign-in: a `break_glass_enrollment` event with `severity: 'high'` and a notice to every admin.

- 7ae63d1: Recovery codes, and restricted recovery sessions (#398).

  - `GET /recovery-codes` reports how many of the user's codes are left. `POST /recovery-codes` returns a new set of ten single-use codes (`XXXXX-XXXXX`), the only time they are shown, and invalidates the previous set; replacing a set needs a fresh step-up. Codes are stored as keyed hashes.
  - `POST /recovery-codes/redeem`, with the pre-auth token from `/login`, signs in with a code. It is rate limited like an OTP, is not subject to account lockout, and works whatever `login_methods` or `phishing_resistant_only` say. Turned off with `recovery_codes.enabled`.
  - The session a code issues is a recovery session: `recovery: true` and `nextStep: "enroll_passkey"` in the response, a `recovery: true` claim in the access token, and `403 enrollment_required` on every access route except passkey and TOTP enrollment, recovery codes, `GET /users/me` and logout, until a new factor is enrolled. Refreshing keeps the restriction; enrolling lifts it.
  - `POST /login` lets an account continue to the code when it would otherwise be answered with a lock or a decoy (no passkey, locked or left with no allowed method) and holds an unused code.
  - `GET /system-config/public` reports `recoveryCodes`.
  - Migration: new `recovery_codes` table, and `sessions.recovery`.

  See docs/account-recovery.md.

- 5f41ee0: `OAUTH_ALLOW_UNBOUND_STATE` is removed. Every OAuth callback must carry the binding `/start` returned, as clients from `@seamless-auth/client` 0.7.1 (`@seamless-auth/react` 0.18.1, `@seamless-auth/react-native` 0.3.3) do. A callback without one is refused with `400 Invalid OAuth state` and audited as `state_binding_missing`, whatever the variable says. A deployment that still sets it gets a boot warning that it is ignored.

  Breaking for any client older than those SDK versions that starts OAuth sign-in: upgrade it before this release.

- 4205828: The server's own secrets no longer fall back to the service token (#447).

  - In production, `REFRESH_TOKEN_LOOKUP_SECRET` and `DECOY_SUBJECT_SECRET` are always required, `TOTP_SECRET_ENCRYPTION_KEY` once any TOTP credential exists, and `OAUTH_STATE_SECRET` once an OAuth provider is configured. The server refuses to start without the ones it needs and names each one.
  - Adding an OAuth provider (`POST /system-config/oauth-providers`, or `oauth_providers` in `PATCH /system-config/admin`) answers `409 { "error": "secret_required", "variable": "OAUTH_STATE_SECRET" }` while it is unset, and `POST /totp/enroll/start` answers the same for `TOTP_SECRET_ENCRYPTION_KEY`.
  - Development keeps a fixed development-only value for each unset secret, with a warning.
  - The boot warning about secrets sharing the service token is gone, since none do.

  Breaking for a production deployment that relied on the fallback: before upgrading, set each missing variable to the current service token value, so existing sessions, TOTP enrollments and OAuth sign-ins in flight stay valid. See docs/production-operations.md.

- 41071ea: Auth policy changes are versioned, can be staged as a draft, and can be dry-run and rolled back.

  - New routes under `/system-config/policy`: read the published version and draft, save or discard the draft, publish it, roll back to an earlier version, list versions, and dry-run a policy against recent sign-ins. Publish and rollback need `admin:write` and a fresh step-up, take `expectedVersion`, and answer `409 policy_version_conflict` when another version was published since.
  - Every policy change is recorded in the new `policy_versions` table, including a whole-config `PATCH /system-config/admin` that changes a policy key (source `config_patch`). The first boot after upgrading records the policy in force as version 1 (source `bootstrap`). Run the migration before starting this release.
  - The dry run reports, per account that signed in during the window, the sign-ins a candidate policy would refuse and whether the account would be locked out. It evaluates at most 10,000 accounts. Accounts in `BREAK_GLASS_EMAILS` are counted, never listed.
  - New auth event types: `policy_draft_saved`, `policy_draft_discarded`, `policy_published`, `policy_rolled_back` and `policy_dry_run`.

  The dry run also reports `authenticator_not_allowed` and `synced_passkey_blocked` for an account holding a passkey the candidate authenticator policy would not admit at enrollment. Those passkeys keep signing in, so such an entry counts no refused sign-in and is never `lockedOut`.

- 894a8bf: Moves to `@seamless-auth/types` 0.30.0.

  - OAuth provider config is refused at request validation when `clientSecretEnv` does not end in `_CLIENT_SECRET` or a provider URL is not `http(s)`, the same rules 0.19.4 enforced after parsing. The production-only checks (https, public destinations) stay in the server.
  - New system config keys `recovery_codes` (`RECOVERY_CODES`, default `{"enabled":true,"requireAtEnrollment":false}`) and `account_recovery` (`ACCOUNT_RECOVERY`, default `{"enabled":false,"delay":"24h"}`), seeded at boot and patchable. The recovery features that read them arrive in this release.

### Patch Changes

- ea27343: Changing a user's email or phone through `PATCH /admin/users/{userId}` now signs the user out and tells them (#475).

  - Every active session for the user is revoked, in the same transaction as the change. Access tokens already issued stay valid until they expire.
  - A notice goes to the previous address and to the new one, by email for an email change and by SMS for a phone change, through the configured direct transports. A failed notice does not fail the request.
  - The `internal_user_updated_by_owner` audit event records `identityChanges` (SHA-256 digests of the previous and new values), `revokedSessions` and the outcome of each notice.
  - With `x-seamless-auth-delivery-mode: external` no notice is sent, because the delivery payload has no kind for account notices yet. Each is recorded as `not_sent_external_delivery`.

  The response shape is unchanged.

- c1b2226: Consume one-time credentials atomically. Email and phone OTPs are now cleared with an update conditional on the issuance that was compared, and a TOTP code is only accepted while the stored counter is still older than it, so concurrent submissions of one valid code yield exactly one success. TOTP enrollment enables the pending credential the same way. The losing request gets the same response and audit event as an invalid code.
- 7b5484c: OTP and magic link limits and links are scoped to the sign-in attempt, so a stranger who knows an address can no longer use up or void the owner's codes and links (#468).

  - The OTP and magic link identity limiters key `flow_rate_limits.*.perIdentity` on the identifier plus the ephemeral token's attempt (`jti`), or the requester's IP when there is none. Another attempt for the same address keeps its own allowance.
  - Every attempt for one identifier together is capped at four times `perIdentity` (20 per window by default), so minting fresh attempts still cannot message an address without bound.
  - `POST /magic-link` expires only earlier links from the same attempt instead of every link for the account.
  - `FLOW_RATE_LIMITS` / `flow_rate_limits` keep their shape and meaning. No new config key.

- e46987a: Update body-parser to 2.4.0 and ip-address to 10.7.4 to pick up fixes for GHSA-27r3-jxmh-p828 and GHSA-rxp7-6hxx-x8q5.
- 88ea07c: The bundled Docker Compose stack serves on loopback only and no longer grants admin to a fixed address (#473).

  - `docker-compose.yml` publishes the API on `127.0.0.1:${API_PORT:-5312}` and no longer publishes Postgres. Docker's port publishing bypasses host firewalls such as ufw, so the old bare port exposed the development defaults to the network. `POSTGRES_PORT` no longer applies to this file; use `docker compose exec postgres psql -U seamless seamless_auth` for a shell.
  - `docker-compose.dev.yml` publishes the API and Postgres on `127.0.0.1` only.
  - Neither file defaults `OWNER_EMAIL` to `owner@example.com` any more. Pass your own, for example `OWNER_EMAIL=you@example.com docker compose up`; without it nobody is granted admin. An existing stack whose owner account was already created keeps its role.

  The release image now builds the admin dashboard from a pinned commit (`SEAMLESS_ADMIN_DASHBOARD_REF`, dashboard v0.11.0) and refuses a build arg that is not a full commit SHA (#474). Overriding it with a tag or branch name fails the build.

- d319607: `GET /users/me` answers `recovery: true` for a recovery session, so a cookie client can route the user back to enrollment after a reload, and `POST /system-config/policy/dry-run` answers `capped: true` when it evaluated only the first 10,000 accounts. The recovery request schemas now come from `@seamless-auth/types` 0.33.0.
- 9f6ba6b: OAuth sign-in respects the per-account passkey requirement (#469).

  - With `passkey_login_fallback_enabled` off, `POST /oauth/:providerId/callback` for an account that holds a passkey now answers `403 login_method_disabled` and issues no session, as the email code, phone code, magic link and TOTP continuations already did. The refusal is recorded as `oauth_login_failed` with reason `passkey_required`.
  - Session issuance now applies the same rule as its backstop, not only phishing-resistant-only mode, so a sign-in path that misses the check fails closed instead of issuing a session.

- ef62675: Send a User-Agent on OAuth provider requests in production. The guarded request path sent none, so GitHub answered the profile fetch with 403 and every GitHub sign-in failed.
- bf48b20: Account recovery works with adapter-owned delivery, and a signed-in owner can cancel it.

  - `POST /recovery/verify` returns the "recovery opened" notices as `deliveries` (`account_notice_email` / `account_notice_sms`, with the `cancelUrl`) to a credentialed caller that owns delivery and lists those kinds in the new `x-seamless-auth-delivery-kinds` header. A caller that owns delivery but does not list them still gets `503 recovery_notice_failed`, since an older adapter would drop a kind it does not know. The adapter manifest marks the route `notices: true`.
  - The recovery code from `POST /recovery/start` carries `purpose: "account_recovery"` under external delivery.
  - `GET /recovery/requests` and `DELETE /recovery/requests/:id` (access session) list and cancel the account's open recovery requests without the token from the notice.
  - Updates `@seamless-auth/types` to 0.31.0.

- 4d2bc08: Self-service account recovery fails closed when the owner cannot be told. `POST /recovery/verify` now voids the request and answers `503` with `recovery_notice_failed` unless the opening notice reached at least one verified address, and it cancels the account's other open requests only after that notice is sent. Before, a request opened even when every notice failed or was skipped for external delivery, so the delay ran without the owner ever getting a cancel link.
- d83d2ac: The registration email OTP path honours `login_methods` for accounts that are already verified (#470).

  - `POST /otp/verify-email-otp` signs an already verified account in only when `email_otp` is a login method (and the passkey rules allow it). Otherwise it answers `403 login_method_disabled` before checking the code, the same answer as `/otp/verify-login-email-otp`. Before, a deployment that removed `email_otp` from `login_methods` could still be signed in to with an email code through this endpoint.
  - `POST /otp/generate-email-otp` (and its deprecated `GET`) refuses an already verified account the same way, and its OpenAPI responses now list `403`.
  - An unverified account still receives and verifies its registration code whatever `login_methods` says.
  - The session is marked as an account verification only when the code actually moved the account from unverified to verified, so the phishing-resistant-only backstop in session issuance stays in force for an existing account.
  - Decoy continuations answer both endpoints the same way a verified account is answered.

- ee9a575: Log out everywhere can no longer miss a session a concurrent refresh was creating (#471).

  - `DELETE /logout/all`, `DELETE /sessions`, `DELETE /admin/sessions/:userId/revoke-all`, device-replacement recovery and OAuth provider retirement revoke with one bulk update instead of reading the sessions and revoking them one at a time.
  - Each also records a per-user cutoff. A session created at or before it is refused on every authenticated request and on `POST /refresh`, which re-reads the cutoff after claiming the rotation, so a rotation that started before the revoke cannot produce a live session. The refusal is `401 invalid_refresh_token`, with `refusal: 'sessions_revoked'` on the `refresh_token_failed` auth event.
  - Validating an access token now reads the cutoff from the session owner's row, one indexed lookup per authenticated request.
  - Migration: `users` gains `sessions_revoked_before`.

- 0eefd6d: Only a verified phone number signs in by phone OTP.

  - `POST /login` finds an account by phone only when that phone is verified, and offers `phone_otp` only for a verified phone.
  - `/otp/generate-login-phone-otp` answers an unverified phone as it answers an account with no phone (`400`), and `/otp/verify-login-phone-otp` refuses it (`401`).
  - The registration phone OTP routes (`/otp/generate-phone-otp`, `/otp/verify-phone-otp`) no longer verify a phone on an account that is already verified. Sending answers `200` and sends nothing; verifying answers `401`. Add or verify a phone on a verified account with an access session through `/registration/phone`.
  - The policy dry run counts an unverified phone as no phone.

## 0.19.4

### Patch Changes

- b4faddd: Completing registration with a magic link now claims the account the same way the email code does (GHSA-9xg2-j8fg-427c).

  - The address is marked verified (`emailVerified`), since opening the link proves it.
  - A phone number verified by a different registration attempt is removed. A phone the same attempt verified, as in phone-first sign up, stays.
  - Accounts that were already verified are unchanged.

  If `phone_otp` is in `login_methods`, review accounts that finished registration by magic link on an earlier version and whose phone was verified before their email: the phone may not be the owner's. Accounts that never had `phone_otp` enabled are not affected.

- b8e8c71: OAuth provider configuration can no longer reach server secrets or internal addresses (GHSA-qx82-28gf-w744).

  - `clientSecretEnv` must name an env var ending in `_CLIENT_SECRET` (for example `GOOGLE_CLIENT_SECRET`). Writes through `PATCH /system-config/admin` and `/system-config/oauth-providers` that name anything else answer `400 { "error": "Invalid OAuth provider" }` with the reasons, and a stored provider that names anything else fails at sign-in without reading the variable.
  - Provider URLs must be `http(s)`. In production they must be `https`, and token, userinfo, JWKS and GitHub email requests connect only to public addresses. The check runs in the connection's own DNS lookup, so a host name cannot resolve one way for the check and another for the request, and IPv6 forms that carry an IPv4 address (NAT64, 6to4, IPv4-mapped and IPv4-compatible) are judged by that address. List an on-premises IdP in the new `OAUTH_PROVIDER_PRIVATE_HOSTS`. Link-local addresses are refused even when listed.
  - Provider responses are capped at 1 MiB and requests time out after 10 seconds.
  - Provider requests no longer follow redirects.
  - An `authorizationUrl` that is not `http(s)` (`https` in production) is refused when stored and when sign-in starts.

  Upgrade note: rename a provider secret variable that does not end in `_CLIENT_SECRET` before upgrading, and add an internal IdP's host to `OAUTH_PROVIDER_PRIVATE_HOSTS`. Destination checks apply with `NODE_ENV=production`, as the published image sets; development mode (the bundled `docker-compose.yml`) leaves them off so local stacks can reach a provider on a private address.

- c6d5e61: Adding someone to an organization requires an administrator (GHSA-v2q2-q246-8chm).

  - `POST /organizations/{organizationId}/members` now requires `admin:write`, the same as `POST /admin/organizations/{organizationId}/members`, and answers `403` otherwise. Any account could create an organization and then add other accounts by email without their consent, which also told it which addresses have accounts. Self-service adds return in v0.20 as invitations the member accepts.
  - `GET /organizations/{organizationId}/members` and the member returned by `PATCH /organizations/{organizationId}/members/{userId}` show the member's `phone` and global `roles` only to `admin:read` callers. Others get `phone: null` and `roles: []`; organization roles and scopes are unchanged.

  Breaking for apps that let non-administrators call `addOrganizationMember` from `@seamless-auth/client`: those calls now fail with `403`. The admin dashboard and the CLI use the admin routes and are unaffected.

  Earlier versions did not record who added a member. If self-service organizations were in use, review `organization_memberships` for members of organizations that a non-administrator created.

- 55c82cf: Passkey sign-in challenges belong to the sign-in attempt that asked for them (GHSA-v9q2-hcqj-ggqr).

  - `POST /webauthn/login/start` stores its challenge against the pre-auth token's attempt (`jti`) and replaces only that attempt's earlier challenge. Starting another attempt for the same account, which only needs its email address, no longer invalidates the challenge the owner is answering.
  - `POST /webauthn/login/finish` checks the assertion against its own attempt's challenge.
  - A pre-auth token without a `jti` is refused on login start with `400`.
  - Challenges are spent with a conditional update, so two verifications racing for one challenge cannot both use it.
  - Migration: `webauthn_challenges` gains `attempt_id`. Passkey sign-ins in progress during the upgrade have to start again.

  Registration and step-up challenges are unchanged: both already need an access session.

## 0.19.3

### Patch Changes

- 1353256: The bundled admin console at `/console` moves to dashboard v0.10.1, which sends the OAuth state binding. Since 0.19.2 the API refuses an OAuth callback without it, so signing in to the console with an OAuth provider failed on 0.19.2 unless `OAUTH_ALLOW_UNBOUND_STATE=true` was set.

## 0.19.2

### Patch Changes

- c3028d6: Pull `follow-redirects` 1.16.1, which fixes GHSA-q3jh-wrc6-jgq8 and GHSA-8r9p-f939-6h3c (credential headers kept on a cross-origin redirect). It reaches the server through Twilio's HTTP client, used only for direct SMS delivery.
- 8649771: `POST /login` now answers `ttl: 300`, the real lifetime of the pre-auth token it returns, instead of the access token lifetime. A caller that set its pre-auth cookie or a timer from `ttl` kept it for the access token TTL (often 15 minutes) while the token inside expired after 5. The signing expiry and the `ttl` on `/login` and `/registration/register` now share one constant, and decoy answers carry the same value as real accounts.
- ae8815d: Bind the OAuth `state` to the client that started the sign-in (#463). The state was signed, expiring and single use, but anyone holding an unconsumed state and its provider code could finish the sign-in in another browser and sign that browser in to their own account (login CSRF, RFC 9700 section 4.7).

  `POST /oauth/:providerId/start` now also returns a random `binding`, and its SHA-256 is signed into the state. `POST /oauth/:providerId/callback` must send that `binding` back, and a callback with a missing or different one is refused with 400 `Invalid OAuth state` before the provider is contacted. The `oauth_login_failed` auth event records `state_binding_missing` or `state_binding_mismatch`.

  This breaks OAuth sign-in for clients that predate the binding. Upgrade `@seamless-auth/client`, `@seamless-auth/react` or `@seamless-auth/react-native`, which keep and send it; server adapters pass it through unchanged. A direct API integration must store `binding` from `/start` and send it with the callback. Until every client is upgraded, `OAUTH_ALLOW_UNBOUND_STATE=true` accepts a callback without one. It reopens the login CSRF while set, warns at boot, and is removed in v0.20.

- 4ec6933: The magic link, OTP and OAuth flow rate limiters key an IPv6 client on its /56 when they fall back to the client address, as the other limiters already do. Keyed on the full address, a client holding a whole IPv6 range could take a fresh bucket for each request. Requests keyed on an email or phone number are unchanged.

## 0.19.1

### Patch Changes

- 5f34195: The bundled admin console at `/console` moves to dashboard v0.10.0. Its magic link page handles the confirmation step for a sign-in link opened on another device (new in 0.19.0), and it no longer requests `/config.js`, which 404'd on every load.

## 0.19.0

### Minor Changes

- 14ebadf: Account lockout no longer takes away a user's passkeys, and `lockoutSeconds` is enforced (GHSA-66gq-4pwg-33jq).

  - Passkey sign-in is not subject to lockout, and failed passkey assertions no longer count towards it. An assertion cannot be guessed, and because `/login` issues an ephemeral token from an email address alone, anyone could previously submit wrong OTP codes until an account locked and so shut its owner out of every method, passkeys included.
  - `POST /login` for a locked account now continues with `loginMethods: ["passkey"]` when the account has a passkey, and answers `423 account_locked` only when it has none.
  - The lock starts at the failure that brings `maxFailures` inside one `windowSeconds` window and lasts `lockoutSeconds` from there. Previously the lock lasted only as long as the failures stayed inside the trailing window, whatever `lockoutSeconds` said, and `retryAfterSeconds` reported `lockoutSeconds` rather than the time actually left. It is now the time left.
  - The lockout counter only counts the failure types that lock, so passkey failures recorded before this release stop counting.

  An account with no passkey can still be locked by repeated wrong codes, which is what lockout is for. Enrolling a passkey keeps a user able to sign in through a lock someone else triggered.

- a894fa1: Magic link sign-in issues one session per confirmed link, to the attempt that requested it, and a link opened on another device needs the person who opened it to confirm (GHSA-9jg2-jjqq-3346).

  - Each link records the `jti` of the ephemeral token that requested it, and `GET /magic-link/check` only looks up links for the polling attempt. Another ephemeral token for the same address cannot collect it.
  - The first check after the link is confirmed issues the session and marks the link redeemed. Later checks for the same attempt answer `200 { "message": "Success" }` without tokens, so a second tab in the same browser still sees the sign-in complete and reads the session it already has.
  - `GET /magic-link/verify/{token}` consumes the link only when it is opened on the requesting device: proven by the requesting attempt's ephemeral bearer token when the adapter forwards it, otherwise by the IP address and user agent a trusted adapter forwards with its service token. A fingerprint no adapter vouched for does not count, since behind an adapter that does not forward client context every request carries the adapter's own address. Opened anywhere else it answers `409 confirmation_required` with the requesting platform and time, and leaves the link unused, so a mail scanner or a click on a link someone else requested no longer signs that someone in.
  - New `POST /magic-link/verify/{token}/confirm` consumes the link after the person who opened it approves.
  - New auth event `magic_link_confirmation_required`.
  - A request or poll with an ephemeral token that has no `jti` is refused with `400`.
  - Migration: `magic_link_tokens` gains `attempt_id`, `requested_device_class` and `redeemed_at`. Links requested before the upgrade can no longer be used; they expire within fifteen minutes.

  Breaking for clients: a link opened on a different device now needs a confirmation screen. SDK versions without one show the 409 as an error.

  Upgrade the server adapter together with the API. Current adapters (`@seamless-auth/express`, `@seamless-auth/fastify`, `@seamless-auth/nextjs`, and the Go, Python and Rust adapters) forward the browser's pre-auth token on verify, which proves a link opened in the requesting browser. On an older adapter that proof is missing: Express still forwards the browser's address, so same-browser links keep working there, but `@seamless-auth/nextjs` forwards no address unless `resolveClientIp` is configured, so a link opened in the requesting browser is answered with the confirmation step.

- 266658c: The server refuses to start in development mode on a deployment reachable from outside.

  Anything other than `NODE_ENV=production` turns on per-instance signing keys, the `/docs` explorer, fallback development secrets and the rate limit and conformance escape hatches. When `ISSUER` or any `APP_ORIGINS` entry is not local (`localhost`, `*.localhost`, `*.test`, a single-label name, or a loopback or private address), boot now stops with an error naming each one. The published image sets `NODE_ENV=production` and is unaffected; the bundled compose file and the CLI's local stacks are local and keep working.

  Set `SEAMLESS_ALLOW_INSECURE_DEV=true` to run development mode on such a host on purpose. It logs a warning, and `/health/status` reports `degraded.insecureDevelopmentMode: true`. `degraded.audit` is now optional in that response, since an instance can be degraded for either reason.

- 28ce894: The API refuses to leave a deployment with nobody who can administer it.

  `DELETE /admin/users`, a role change through `PATCH /admin/users/{userId}`, and `DELETE /users/delete` now answer `409 { "error": "last_admin" }` when they would remove the last active user holding `admin:write` (granted by `admin`, `admin:write` or `admin:*`). The refusal is audited as `admin_last_admin_change_refused`. Previously the only way back was a direct database edit, since `OWNER_EMAIL` grants admin only when the account is created.

- e279e81: A response that does not match its declared schema is no longer sent. The API answers `500 { "error": "Internal server error" }` instead, the same body as its error handler, and logs the route and the failing paths. Response schemas are what keep responses minimal, so a payload that breaks one is exactly the one that might carry more than it should.

  A route that declares a single response schema now holds only its `200` to it, as the OpenAPI document already said. Error bodies on those routes, such as the `404` from `GET /users/me`, were being checked against the success schema.

- 22adadc: Read the service token from `SEAMLESS_SERVICE_TOKEN`, the name used across the Seamless ecosystem.

  - `SEAMLESS_SERVICE_TOKEN` is now the preferred env var for the trusted server-adapter and internal bearer secret, and for the secrets that fall back to it (`REFRESH_TOKEN_LOOKUP_SECRET`, `TOTP_SECRET_ENCRYPTION_KEY`, `OAUTH_STATE_SECRET`, `DECOY_SUBJECT_SECRET`).
  - `API_SERVICE_TOKEN` keeps working as a fallback, so existing deployments need no change. When only the old name is set, the server logs one info notice at boot naming the preferred variable.
  - Setting both names to different values stops the server at boot with an error naming both. Setting both to the same value is fine.
  - `validateEnvs.sh` accepts either name, and the bundled compose files now pass `SEAMLESS_SERVICE_TOKEN` (falling back to `API_SERVICE_TOKEN` from the host environment).

- 7c674ef: Tokens are checked more strictly.

  - Access and ephemeral tokens must carry `aud` equal to the issuer, as every token this server signs already does, and a `typ` of `access` or `ephemeral`. Previously the audience was not checked, so the posture doc's claim that it was held only for the adapters.
  - Internal service tokens must carry an `exp` no more than an hour (plus a minute of clock skew) away. A service token minted without `exp` used to be accepted forever. The Seamless adapters mint them for 60 seconds and are unaffected; a caller that mints its own must set `exp`.

### Patch Changes

- b6e8d7c: `openapi.json` and `adapter-manifest.json` now carry the package version. The release version step regenerates both, and the contract test fails when either file drifts from the route definitions or from `package.json`. Both said 0.17.0 through the 0.18.0 release.
- 6344f51: The server logs a warning at boot naming each of `REFRESH_TOKEN_LOOKUP_SECRET`, `TOTP_SECRET_ENCRYPTION_KEY`, `OAUTH_STATE_SECRET` and `DECOY_SUBJECT_SECRET` that is unset and so falls back to the service token, with what rotating the service token would then break. `docs/production-operations.md` describes how to separate them safely: set each to the current service token value first, then rotate the service token.

  The fallback to the service token is deprecated and is removed in v0.20, which requires each secret whose feature is in use. Set them now, to the current service token value, so the upgrade is a no-op.

## 0.18.0

### Minor Changes

- f0a7866: Publish an adapter manifest so server adapters can be driven by data instead of a hand-maintained route list (#372).

  - `GET /.well-known/seamless-adapter.json` describes every route a server adapter exposes: which held token it sends (`none`, `preAuth`, `registration`, `access`, `refresh`), which tokens a response issues or clears, which body fields reach the browser under the adapter's cookie transport, and which routes support external message delivery. The same document is committed as `adapter-manifest.json` and regenerated by `npm run generate:api`.
  - Routes declare this with a new `adapter` option on `defineRoute`. Registration fails when a public route does not say whether adapters expose it, when an ephemeral route does not say which token it takes, or when a route that always returns a token does not say what it issues.
  - The four OTP send routes and the magic-link request now accept `POST`. They send a message, and a `GET` can be triggered cross-site without a CORS preflight. The `GET` forms still work and are marked deprecated.

## 0.17.0

### Minor Changes

- 4b04cec: Make `auth_events` append-only and tamper-evident. A new migration adds a hash chain (`seq`, `prev_hash`, `hash`, assigned by an insert trigger and serialized through a one-row `auth_event_chain_head` table), and triggers that refuse UPDATE, TRUNCATE, and any DELETE outside the retention job. `GET /admin/auth-events/integrity` recomputes the chain and reports the first edited, missing or reordered row, along with the current head to record outside the database.

  The migration drops the `auth_events.user_id` foreign key. Its `ON DELETE SET NULL` rewrote audit rows whenever a user was deleted. Audit rows now keep the id of the user they were about after that user is deleted. Existing rows are chained in the order they were written when the migration runs, which takes a pass over the whole table.

- be0c1c6: Add audit event retention and a bulk export.

  - `AUDIT_RETENTION_DAYS` expires audit events older than the period. Expired events are first written to `AUDIT_ARCHIVE_DIR` as NDJSON files, each with a `.sha256` file beside it, and only then deleted. Without an archive directory nothing is deleted. Retention removes only a contiguous run from the start of the hash chain, and never the newest event, so what remains still verifies. `AUDIT_RETENTION_DATABASE_URL` lets the job run as a separate role that holds DELETE. The job runs daily, and each run logs the chain head as an external anchor.
  - `GET /admin/auth-events/export?from=&to=` (admin, fresh step-up) streams every event in a period as one `application/x-ndjson` download. Each line carries the exact hashed payload, and a trailing manifest gives the count, the `seq` range, the anchor hash and the last hash, so the file can be verified without the database. Exports are themselves recorded in the audit trail.

- bb7de70: Add an authentication coverage report for assessment and insurance responses (#178).

  - `GET /admin/reports/authentication-coverage` (admin read) reports, for a period (`from`, `to`, default the last 90 days), how many active users hold a passkey overall, per organization and per `month` or `week` bucket, alongside the login and authenticator policy enforced now, the authenticator mix by AAGUID (with backup eligibility) and completed sign-ins by method.
  - `organizationId` scopes every figure to one organization's current members.
  - `format=csv` returns the same report as a `text/csv` attachment for pasting into a document.
  - Code sign-ins now record `metadata.channel` (`email` or `sms`) on `verify_otp_success`, so the report can tell email codes from phone codes. Older rows are reported as `otp`.

- 6dd2ced: Migrations can now run once per deploy instead of on every container start.

  - The server checks at startup that every migration it ships with has been applied, and refuses to start while one is pending. This uses one query on the connection startup already opens. An older build starting against a newer schema, as a rollback does, is allowed and logged.
  - `RUN_MIGRATIONS=false` skips the entrypoint's migration step, which on a 0.5 vCPU task was about 3 of the 6.8 seconds of boot. The default is unchanged.
  - Running the image with the `migrate` argument validates the environment, applies pending migrations (creating the database if needed) and exits, for a one-off task per deploy. That also ends the race where every task in a scaled service applied the same migration.

  A process started directly with `node dist/server.js` against an unmigrated database now exits with a message naming the first pending migration, instead of failing later on a missing column.

- bc7f8ca: Track and invite passkey enrollment, for moving an organization onto passkeys after importing its users (#338).

  - `GET /admin/enrollment` lists active users with their WebAuthn credential count and status (`none`, `one`, `two_or_more`), filterable by organization, status, imported users and email, with a per-status summary.
  - `POST /admin/enrollment/invites` emails users a notice to sign in and add a passkey. The link is the tenant's sign-in page (`signInUrl`, default `<frontend_url>/login`) and carries no credential.
    - Targets are `userIds` (up to 200) or an `organizationId`, whose unenrolled members are invited 200 at a time. Anyone invited in the last day is skipped, and the response reports what `remaining` is left.
    - With `x-seamless-auth-delivery-mode: external`, each result carries the delivery for the caller to send.
    - Answers 409 when no sign-in method other than passkey is enabled.
    - Each invite is logged as `admin_enrollment_invite_sent`.
  - New `prompt_passkey_enrollment` setting (default `false`, env `PROMPT_PASSKEY_ENROLLMENT`). With it on, email and phone code sign-ins and magic link sign-ins carry `nextStep: 'enroll_passkey'` for a user with no passkey.

  Requires a database migration, `@seamless-auth/types` 0.26.0 and `@seamless-auth/messaging` 0.2.0.

- a132e8c: OAuth sign-in now supports cutting an organization over from a legacy identity provider.

  - OAuth providers gain `promptPasskeyEnrollment` (default `false`). With it set, a successful `POST /oauth/:providerId/callback` carries `nextStep: 'enroll_passkey'` when the user has no passkey yet. The session in the response is a full access session, so the client can send the user straight into passkey enrollment. Absent means there is nothing further to do.
  - `PUT /admin/organizations/:organizationId/oauth-providers/:providerId/retirement` retires a provider for one organization, and `DELETE` on the same path restores it for a rollback. Each change is recorded as an `admin_oauth_provider_retired` or `admin_oauth_provider_restored` auth event. A member of any organization that retired the provider is refused at the callback with `403` and code `oauth_provider_retired`, before any account is claimed or linked. Retiring a provider also revokes every live session of every member of the organization, whichever method started it, so the cutover takes effect immediately; the count is recorded on the auth event. Retiring a provider that is already retired revokes nothing.
  - Organizations gain `retiredOAuthProviders` in every organization response.

  Contract change: clients that switch exhaustively over OAuth error codes need the new `oauth_provider_retired` code. Requires a database migration and `@seamless-auth/types` 0.25.0.

- c68a315: Add a phishing-resistant-only login mode and enforce the passkey fallback rule on every continuation endpoint.

  - New `phishing_resistant_only` system config key (env `PHISHING_RESISTANT_ONLY`, default `false`). When on, a session starts only from a passkey: email and phone codes, magic links, TOTP and OAuth are refused with `403 login_method_disabled` (OAuth providers are hidden), whatever `login_methods` says, and the public config reports `loginMethods: ["passkey"]`. The email code that verifies a new account's address still starts one session so the first passkey can be enrolled. Session issuance refuses a non-passkey factor in this mode as a backstop. Requires `@seamless-auth/types` 0.27.0.
  - `passkey_login_fallback_enabled: false` now binds on the continuation endpoints themselves, not only on the method list `/login` returns. A user who holds a passkey gets `403 login_method_disabled` from the email and phone code, magic link, TOTP login and email verification endpoints. Previously those endpoints checked only whether the method was enabled for the deployment.
  - `POST /totp/verify-login` can now answer `403 login_method_disabled`.
  - Decoy responses for unknown identifiers mirror both rules, so the refusals do not reveal whether an account exists.

- c2edfbc: `GET /internal/metrics/dashboard` and `GET /internal/security/anomalies` accept `from` and `to` (#132), with the same validation as the `/internal/auth-events/*` endpoints and a default of the last 24 hours. Both responses carry the `window` they covered.

  - Dashboard metrics adds `newUsers`, `loginSuccess`, `loginFailed`, `successRate`, `otpUsage` and `passkeyUsage` for the requested window. The `*24h` fields keep meaning the last 24 hours.
  - Security anomalies takes `limit` (1 to 200, default 200) and `offset`. `total` now counts every match in the window. It used to report the number returned, which was capped at 200, so a caller could not tell there were more.

  Requires `@seamless-auth/types` 0.28.0.

- aecf347: Relicense from AGPL-3.0-only to the Apache License, Version 2.0 (#335). The `LICENSE` file, the `license` field and the license header in every source file now say Apache-2.0. The commercial license offer in the README is removed, since Apache-2.0 already allows embedding the API in a proprietary product or running it as a managed service.
- d3f78d0: Remove the deprecated `GET /logout`, which signed out every session of the current user. Use `DELETE /logout/all` for that, or `DELETE /logout` for the current session only. `GET /logout` now answers 404. Every first-party client (`@seamless-auth/server`, `@seamless-auth/react`, `seamless-cli`) already uses `DELETE`. This is a breaking change for any other caller that still sends `GET`.
- 7b868d2: Record store review account use and report whether review accounts are on (#331).

  - Email code events for an address that is issued the fixed `REVIEW_ACCOUNT_CODE` (`otp_success`, `otp_failed`, `verify_otp_success`, `verify_otp_failed`) now carry `metadata.reviewAccount: true`. The code is never recorded.
  - `GET /admin/review-accounts` (admin read) returns `enabled`, the listed `emails`, `codeConfigured` and `recentSignIns` (sign-ins, failed verifications and the last sign-in by a review address in the last `days` days, default 30). The code is never returned.
  - Review accounts stay configured by `REVIEW_ACCOUNT_EMAILS` and `REVIEW_ACCOUNT_CODE`.

- cc1d3c6: Refresh rotation no longer resets the absolute session lifetime. Each session now records when its rotation chain began (`chainStartedAt`, new migration), and a rotated session expires at that start plus `refresh_token_ttl` instead of a full lifetime from the refresh. A session that refreshes continuously therefore ends at the absolute bound and the user signs in again. The idle bound still slides on each refresh, capped at the absolute one.

  `refreshTtl` in the `/refresh` response is now the time left in the chain rather than the full `refresh_token_ttl`. A refresh refused because the chain ran out, or because the session went idle, is recorded as `refresh_token_failed` with `metadata.refusal` set to `absolute_lifetime_reached` or `idle_timeout`, so it can be told apart from an unknown or revoked token. Sessions that exist when the migration runs are capped from their most recent refresh.

### Patch Changes

- 0d0f422: Ship admin dashboard `v0.9.1` at `/console` (was `v0.7.0`). It adds the passkey enrollment view, the authentication coverage report, the audit trail panel, the phishing-resistant-only setting, ranged headline metrics and anomalies, and the store review accounts notice, which use routes this API now serves.
- bdb8fbd: Development signing keys are now created at startup, before the server listens, so `GET /.well-known/jwks.json` publishes a key from the first request. If no dev key can be read, the endpoint answers `{ "keys": [] }` and logs why, instead of a 500.

  The dev key directory defaults to `./keys/dev` (`/app/keys/dev` in the image) and can be moved with `SEAMLESS_DEV_KEYS_DIR`. The bundled `docker-compose.yml` keeps `/app/keys` on a `dev-keys` volume, so a recreated container keeps its key. The public key is derived from `private.pem`, so only the private key has to survive.

  The dev `kid` is no longer the constant `dev-main`. It is `dev-` followed by the first 16 characters of the key's RFC 7638 JWK thumbprint, so a regenerated key gets a new `kid` and adapters that cache the JWKS refetch it on their own. Anything that looks the dev key up by the literal `dev-main` should read the `kid` from the JWKS instead. The `kid` on adapter service tokens is not checked by the API and is unaffected.

- 2601963: Support Node 22 and newer. The `engines` field now requires `>=22` instead of `>=24 <25`, and CI runs the test suite on Node 22, 24, and the latest release (fells-code/seamless-auth-api#339).
- a132e8c: Fix `PATCH /system-config/oauth-providers/:id` resetting settings the request did not mention. The parsed patch carried every default from `@seamless-auth/types`, so `{ "enabled": false }` also set `allowSignup: true`, `accountLinking: 'email'` and `requireEmailVerified: false`, emptied `scopes` and `redirectUris`, and reverted the claim paths. Fixed by `@seamless-auth/types` 0.25.0 (fells-code/seamless-auth-types#83).
- 7a003fa: Update `proxy-addr` to 2.0.8 for GHSA-jqcg-44mw-7w3h (critical), where a client could spoof its IP through an IPv4-mapped IPv6 address when a trusted proxy subnet is configured. It affects deployments that set `TRUST_PROXY`, where the client IP feeds rate limiting, lockout and the audit log.
- a956ba0: Update `@simplewebauthn/server` to 14.0.3 for GHSA-2g3p-m8c9-hhwh and GHSA-j3h4-m3m2-7p7j. During registration, an attestation certificate chain could make the server fetch a CRL from an attacker-chosen URL and cache it unverified in the process-wide revocation cache, influencing revocation checks for later registrations. 13.x carries the same code and has no patched release. The advertised public key algorithms are unchanged, since the API sets them explicitly, so the new ML-DSA (post-quantum) default does not apply.

## 0.16.0

### Minor Changes

- e1fe45a: Add `POST /admin/users/import` for moving users across from another identity system. It takes up to 200 rows per request, matches each on the source system's id and then on email, and applies each row on its own so one rejected row does not stop the batch. `dryRun` reports the outcome without writing.

  Imports carry no credentials: an imported user stays unverified until they register with the imported email. Roles and organization memberships are only ever added, an existing account's email is never changed, admin roles are refused, and an external id is never linked to an existing account that holds an admin role. Each created or updated account is recorded as `admin_user_imported` and each batch as `admin_user_import_completed`, against the acting admin.

  Adds the `user_external_ids` table (migration `20261005120000`). Requires `@seamless-auth/types` 0.24.0.

- 1189573: OAuth providers can now be OpenID Connect providers. With `issuer` and `jwksUri` set, the callback requires an ID token, verifies it (signature against the provider's published keys, issuer, audience, expiry, and the nonce bound into the signed OAuth state, asymmetric algorithms only), and reads the profile from its claims instead of calling `userInfoUrl`. A token that fails is refused with `400` and code `oauth_invalid_id_token`.

  A provider with `externalIdSource` and `externalIdJsonPath` also links a first sign-in to the user imported under that source (`POST /admin/users/import`) whose external id equals that ID token claim, such as Entra ID's `oid`, so imported users can sign in through the directory they came from without relying on its email. The account is marked claimed, and a phone verified before then is removed. Requires `@seamless-auth/types` 0.24.0.

- 1189573: OAuth sign-in now links to an existing account, or creates a new one, only when the provider asserts the email is verified (`email_verified: true`), whatever `requireEmailVerified` is set to. A profile without that assertion is refused with `400` and code `oauth_email_not_verified`, the same response an explicitly unverified email already gets. Identities that are already linked keep signing in as before.

  GitHub's `/user` carries no verification status, so a GitHub provider (recognised by a `userInfoUrl` of `https://api.github.com/user` or a GitHub Enterprise Server `/api/v3/user`) now reads `/user/emails` and uses the address GitHub lists as verified: the profile email when it is verified, otherwise the primary verified one. This needs the `user:email` scope, which the CLI preset already requests.

  This is a breaking change for providers whose profile does not include `email_verified`, such as Microsoft Graph's `oidc/userinfo`: new users and first-time links through them are refused until the provider supplies a verified email. An existing account that had not yet verified its email (for example one created by an admin) is marked verified when a verified provider email links to it.

  When an account's email is verified for the first time, through email OTP or a verified OAuth email, a phone that was verified before then is kept only if the same registration attempt verified it. Phone-first sign up is unaffected; a phone verified under a different attempt is removed. Adds the `users.phone_verified_attempt_id` column (migration `20261005150000`).

## 0.15.1

### Patch Changes

- a6e008a: `GET /sessions` lists only the sessions a user can still use.

  Refreshing rotates a session into a new row and marks the old one with
  `replacedBySessionId`, but never revokes it, and an expired session is never revoked
  either. The list filtered on `revokedAt` alone, so every refresh added a row and a user
  who kept one browser signed in for a few days saw a dozen or more sessions for it. The
  list now applies the same conditions as the admin session list and the concurrent session
  policy: not revoked, not replaced, and within both its absolute and idle expiry.

## 0.15.0

### Minor Changes

- 4ff2077: Store review accounts: an address listed in `REVIEW_ACCOUNT_EMAILS` is issued `REVIEW_ACCOUNT_CODE` as its email code instead of a random one.

  App Store and Google Play reviewers sign in to a demo account and cannot read the inbox a passwordless code goes to. With both variables set, the listed addresses get the configured six-letter code, which can go in the review notes. The code is still stored hashed, expires, is rate limited and is delivered as usual. Boot fails when the addresses are set without a valid code. Both unset, nothing changes.

### Patch Changes

- 8fbd5ee: Update transitive dependencies to clear npm audit advisories in axios, brace-expansion, ip-address and moment.

## 0.14.1

### Patch Changes

- b092487: A decoy continuation under external delivery no longer hands the SDK a message to send.

  When an adopter runs external delivery, the decoy responders for an OTP send and a magic
  link request answered with a `delivery` block like a real account's, addressed to the
  decoy's synthetic `@example.invalid` email. The SDK mailed it, the domain never resolves,
  and the adopter's mail provider retried for hours and then bounced it against the
  adopter's sending identity. Every sign-in attempt for an unknown address was a guaranteed
  bounce, fourteen hours later, on traffic the adopter does not control (#321).

  The responders now omit the block. It is only readable by a caller holding a service
  token, so a stranger sees the same answer as before, and the SDK's `deliverAuthMessage`
  already sends nothing when the block is absent. `decoyOtpFor` had no other reason to
  exist and is removed. `docs/security-posture.md` says why parity at the SDK's edge was
  not worth a bounce per probe.

## 0.14.0

### Minor Changes

- 5bf51ca: Read the per-flow rate limits from system config, and document what a native client needs.

  The OTP, magic link and OAuth limiters carried their values as constants: 10 OTP sends and 20
  magic links per IP per 15 minutes, 5 per address, 30 OAuth starts per IP and 10 per provider.
  Those suit a web audience and refuse a mobile one, because carriers put thousands of
  subscribers behind one IPv4 address. The six limiters now read `flow_rate_limits` from system
  config (`FLOW_RATE_LIMITS` from the environment on first boot), an object whose defaults are
  exactly those constants, so an instance that sets nothing behaves as it did. A changed limit
  applies on the next request; a changed `windowSeconds` builds a fresh limiter for that window.
  `perIdentity` values guard the address and rarely need changing; `perIp` values are what a
  deployment serving a native app raises.

  `@seamless-auth/types` moves to 0.22.0, which adds the key, and `openapi.json` and the generated
  types pick it up on the system config routes.

  Docs gain a "Native and mobile clients" section in `api-contract.md` (RP ID and origins for iOS
  and Android, magic link and OAuth destinations, the tenant-wide session lifetime, refresh reuse
  detection, authenticator policy), a "Flow rate limits" section in `configuration.md`, and the
  client SDK packages in `ecosystem.md`.

## 0.13.2

### Patch Changes

- 528f627: Keep the TLS options when `DATABASE_URL` carries `sslmode`. `resolveSslOptions` turns `DB_SSL`,
  or an `sslmode` on the connection string, into Sequelize's `dialectOptions.ssl`, but Sequelize
  then read the same `sslmode` for itself and let pg-connection-string's reading of it replace
  those options. A URL carrying the parameter had its certificate verified whatever `DB_SSL` or
  `DB_SSL_REJECT_UNAUTHORIZED` said, which against Amazon RDS is a boot failure, and `DB_SSL=false`
  could not turn TLS off for it. Sequelize is now constructed with `sslmode` taken out of the URL,
  once `resolveSslOptions` has read it. Nothing changes on the discrete `DB_*` path, whose URL
  never carries the parameter.

## 0.13.1

### Patch Changes

- f2e5fe9: Close the open Trivy findings on the release image. The runtime stage now applies Debian
  security updates at build time, so fixes such as the pcre2 out-of-bounds reads
  (CVE-2026-86145, CVE-2026-89161) land without waiting for the node base image to be
  rebuilt. `qs` moves to 6.16.0 and `uuid` (pulled in by sequelize) is overridden to 11.1.1.

## 0.13.0

### Minor Changes

- 2486d52: `GET /internal/metrics/funnel` reports how long the passwordless path takes and how far
  passkeys are adopted.

  Four blocks, each carrying the count it was computed over: `timeToRegistration` (self-serve
  account creation to first completed sign-in, per user), `timeToLogin` (`login_success` to the
  completed sign-in it led to, per attempt), `passkeyAdoption` (of the accounts created in the
  window, how many hold a passkey) and `timeToFirstPasskey`. Medians and p90s are in seconds and
  `null` when there is nothing to measure. The endpoint takes the same `from` and `to` window as
  the other metrics routes and sits behind `admin:read`.

  Passkey adoption is counted from `credentials` rows rather than events, because
  `registration_success` fires on new-user registration, phone registration, magic link
  completion and passkey enrollment alike. Time to login is bracketed by user and time, since the
  ephemeral token carries no flow id: the first completed sign-in after a `login_success`,
  within the five minute ephemeral TTL and before that user's next attempt. OAuth attempts are not
  included, as `oauth_login_started` carries no user id.

- c7902d4: Instrument the auth path: every `auth_events` row now carries the dimensions the passwordless
  claim is measured along, and `GET /internal/metrics/sign-ins` reports sign-in outcomes by them.

  Five columns are added to `auth_events`, recorded at write time because none can be
  backfilled. `deployment_id` is `APP_ID`, so rows collected across a fleet stay attributable.
  `device_class` folds the user agent into a platform family (`ios`, `android`, `macos`,
  `windows`, `linux`, `chromeos`, `bot`, `unknown`), since platform is where passkeys differ.
  `mail_provider` folds the subject's address into a consumer provider or `other`, never the
  domain, so the rows can be published. `owner` records whether the subject is in `OWNER_EMAIL`,
  which is what makes "did somebody other than the owner sign in" a query. `attempt_id` is the
  ephemeral token's new `jti`: `/login` and `/registration/register` mint it, write it on the row
  that starts the attempt, and every step taken on the token carries it, so one sign-in's steps
  correlate exactly rather than by adjacency in time. `user_agent` widens to `text` at the same
  time, since a real browser user agent could exceed the old 255 character column and fail the
  whole audit write.

  Deliverability is now recorded on both ends of a send. Every OTP send is one `otp_success` row
  with `metadata.channel` (`email` or `sms`), including the send registration makes, which used
  to write none. A send the provider refuses is a new `otp_failed` event with
  `reason: 'Delivery failed'`, distinguished from a server fault by a typed `DeliveryError`.

  The adapter can now forward the browser's user agent as `x-seamless-client-user-agent`, honoured
  under the same service-token rule as `x-seamless-client-ip`. Without it every row records the
  adapter's own user agent and the device class breakdown reads `unknown`. The middleware that
  applied the trusted address is renamed `applyTrustedClientContext`.

  `GET /internal/metrics/sign-ins` answers, over a `from` and `to` window, how many attempts
  succeeded and failed per method, device class, mail provider and owner flag, plus where attempts
  stop (`started`, `delivered`, `presented`, `completed`). It counts a method presented within an
  attempt rather than an event, so a completed OTP sign-in, which logs `verify_otp_success`
  twice, counts once. Behind `admin:read`, like the funnel endpoint.

  `docs/telemetry.md` records how each dimension is derived, the fleet-wide form of the query,
  and the publishability and retention decision: aggregates are what leave a deployment, never
  rows, and the dimensions follow whatever `auth_events` retention becomes.

- cc7776d: Ship admin dashboard v0.7.0 in the API image.

  `SEAMLESS_ADMIN_DASHBOARD_REF` moves from v0.6.0 to v0.7.0, so the SPA served at `/console`
  picks up that release. Overview gains a Passwordless Funnel section (time to registration, time
  to login, passkey adoption and time to first passkey, each with the count behind it) and a
  Sign-in Outcomes section (success rate, where attempts stop, and the breakdown by method,
  device and mail provider).

  Both read routes that ship in the same API release as this change, `GET /internal/metrics/funnel`
  and `GET /internal/metrics/sign-ins`, so the image and the console it serves agree. The ref is a
  release tag rather than a floating branch, so the dashboard only changes when this value does.

### Patch Changes

- 042c18f: Index `auth_events` on `(user_id, created_at)`, `(type, created_at)` and `created_at`.

  `auth_events` was indexed on `actor_user_id` and `session_id` but not on `user_id`, the
  column the per-user event list filters by and the funnel queries self-join on, nor on
  `type`, which the login stats and funnel queries filter by inside a `created_at` window,
  nor on `created_at` itself, which every read orders or windows by. Each of those reads
  scanned the whole table, which gains a row on every authentication and is never pruned.

  `GET /admin/auth-events?userId=` now walks one index range in `created_at` order and
  stops at the page limit instead of sorting every event for the user, and its paired
  count is answered from the index alone. The same index serves the summary and
  timeseries endpoints when scoped to a user. Login stats and the funnel queries' cohort
  selection (`type = ... AND created_at BETWEEN ...`) read the `(type, created_at)` index,
  and the time-to-login self-join uses it on both sides. The unfiltered event list, which
  is the dashboard's default view, and the list windowed only by `from` and `to`, read
  the newest page straight off the `created_at` index instead of sorting the whole table
  for it. The migration only adds indexes and rolling back removes them.

- cc7776d: Return the telemetry dimensions from `GET /admin/auth-events`.

  `@seamless-auth/types` moves from `^0.20.0` to `^0.21.0`. The listing validates its response
  against the shared `AuthEventSchema`, which strips what it does not declare, so until 0.21.0
  carried `deployment_id`, `device_class`, `mail_provider`, `owner` and `attempt_id` the columns
  were written on every row and never returned. They are now, and `openapi.json` documents them.

## 0.12.0

### Minor Changes

- ddd79bd: Ship admin dashboard v0.6.0 in the API image.

  `SEAMLESS_ADMIN_DASHBOARD_REF` moves from v0.5.0 to v0.6.0, so the SPA served at `/console` picks
  up that release. Organizations pages and searches on the server and gains a remove action,
  Overview and Security take a date range, and System Configuration grows an Authenticator Policy
  section covering all seven fields.

  Each of those needs API support that is already in place here: `DELETE
/admin/organizations/:organizationId` exists, the organization list accepts `limit`, `offset` and
  `search`, the internal metrics endpoints take `from` and `to`, and `authenticator_policy` is a
  system config key.

  The ref is a release tag rather than a floating branch, so the dashboard only changes when this
  value does.

## 0.11.0

### Minor Changes

- e686a37: Validate and document the window on `GET /admin/users`.

  The route has always read `limit`, `offset` and `search`, but it declared no
  query schema, so it was the one admin collection whose parameters were absent
  from `openapi.json`. A generated client could not know they existed, and a
  reader checking the document would conclude the endpoint took none. That is the
  same wrong inference that led to organization paging being reported missing.

  The parameters are now declared, so they appear in the generated contract
  alongside the ones on `/admin/sessions`, `/admin/auth-events` and
  `/admin/organizations`, and they are validated the same way: `limit` between 1
  and 100 defaulting to 50, `offset` from 0, and `search` trimmed.

  Two inputs that used to be accepted are now rejected with a `400`. A `limit`
  above 100 was previously honoured in full, so a single call could ask for every
  user in the deployment. A non-numeric `limit` reached Sequelize as `NaN` and
  failed in the database rather than at the edge. An all-whitespace `search` built
  a `%%` pattern that matched every row, so a filter that looked empty returned
  the unfiltered list.

  `seamless-cli` accepts `users list --limit 0` deliberately, meaning ask for
  nothing, and that value is now a `400`. The flag needs a floor of 1, or to skip
  the request when asked for zero rows.

- dd48a91: Add organization deletion and a paginated, searchable admin organization list.

  The admin organization routes were less capable than the collections beside them, and the
  gap blocked the admin dashboard. `GET /admin/organizations` accepted no query parameters
  and returned every row, so a caller could not request a window or ask the server to
  filter, and there was no way to delete an organization at all: the only `DELETE` in the
  group removed a member.

  **`DELETE /admin/organizations/{organizationId}`.** Deletes the organization and every
  membership in it, in one transaction. Members themselves are untouched, and sessions
  scoped to the organization stay active with no organization, though an access token
  already issued carries the old organization id until it expires. Refusing to delete while
  members remain was considered and rejected: every organization is created with an owner
  membership, and member removal refuses to drop the last owner, so no organization created
  through the API could ever reach zero members and such a route could never succeed.

  **`limit`, `offset` and `search` on `GET /admin/organizations`.** The window matches the
  shape `/admin/sessions` already uses, defaulting to 50 rows from offset 0 and capped at 100. `search` matches case-insensitively against name and slug, following
  `GET /admin/users`. The response shape is unchanged, and `total` now counts every
  organization matching the search rather than the length of the returned page, so a caller
  can tell there is another page to ask for.

  Both are additive. Callers that send no query parameters keep working, though a
  deployment with more than 50 organizations will now receive the first 50 rather than all
  of them, which is what `total` is for.

- 42b4c22: Passkey enrollment now requires an access session. This is a breaking change to the
  WebAuthn contract.

  **Why.** `/login` and `/registration/register` both mint an ephemeral token for an
  account that already exists, from an email address alone, and `/webauthn/register/start`
  and `/webauthn/register/finish` accepted that token. Anyone who knew an address could
  enroll a credential against the account and sign in as its owner, including an account
  holding `OWNER_EMAIL` admin roles, without ever seeing the OTP that went to the real
  owner. Both routes now take `auth: 'access'`.

  Nothing legitimate loses a path. Registration proves an address with an email OTP, and
  verifying that OTP issues a session, so every shipped signup flow already holds one by
  the time it offers a passkey. `/webauthn/login/start` and `/webauthn/login/finish` are
  unchanged and still take a pre-auth token, because authenticating is what they are for.

  **Enrollment no longer issues a session.** `/webauthn/register/finish` answered with a
  new access and refresh token pair. Under an access session that would leave the caller's
  existing session live and unrevoked, and count against `max_concurrent_sessions`, which
  can evict the user's other devices. It now answers `200` with the credential it enrolled,
  in the shape `/users/credentials` already uses, and leaves `verified` and `lastLogin`
  alone since the session that authorised the request proved both.

  **Upgrading, and it is lockstep.** A caller that enrolled a passkey with an ephemeral
  token has to verify a factor first and enroll with the resulting session. Callers reaching
  these routes through `@seamless-auth/express`, `@seamless-auth/fastify` or
  `@seamless-auth/react` need the matching adapter release, which forwards the access
  identity for these two routes.

  There is no safe release order between the two. An older adapter sends the token this
  release refuses, and a newer adapter sends one an older API refuses, so enrollment answers
  `401` until both sides land. Upgrade the API and the adapter together.

  The registration decoy responders are removed with the ephemeral gate. A decoy subject
  can no longer reach enrollment, so there is nothing left for them to answer for.

- a43a583: Fix a third set of defects found in a review of `src`.

  **`extraFields` cannot overwrite the session it is added to.** The optional bag added in
  0.9.0 was spread after every session field, so a flow passing `token`, `refreshToken` or
  `sub` would have replaced the real value in the response. Only the OAuth callback passes it,
  and only `returnTo`, so nothing was wrong at runtime; the shape invited it. It is spread
  first now, and the session fields always win.

  **Login success rates count sign-ins.** `login_success` is what the pre-auth step emits once
  it has resolved which methods an identifier may use, before any factor is presented, so a
  rate built from it reported the share of identifiers that resolved to a usable account as
  though it were the share of people who got in. `/internal/auth-events/login-stats` and the
  dashboard's `successRate24h` now count the events that mean somebody finished signing in, and
  the two sets are typed as `AuthEventType`, so a member renamed upstream is a compile error
  rather than a silently empty bucket.

  **The event timeseries classifies every outcome.** Its `success` and `failed` counters
  matched the two login literals, leaving every passkey, OAuth, magic link and OTP outcome out
  of a pair sitting beside a `total` that included them. They go through `authEventOutcome`,
  which the grouped summary in the same file already used.

  **OAuth provider edits are serialised.** Each one read the whole provider array through the
  process-cached config, edited it in memory and wrote all of it back, so two administrators
  adding a provider at once silently dropped one, and an instance holding a five minute old
  cache could overwrite an addition made through another. The row is now read inside the
  transaction with `FOR UPDATE`, and the duplicate and not-found checks run on that locked
  value rather than on a cached copy.

  **An organization and its owner membership are created together.** They were two untransacted
  writes, and a failure between them left an organization nobody is a member of: access is
  granted through membership and nothing deletes an organization, so the row was unreachable
  and unremovable.

  **A policy that turns attestation on after startup takes effect.** The FIDO metadata service
  initialised once at boot, so enabling it later gave half a policy: credentials that could not
  be traced to a manufacturer were still refused, but the lookup that refuses a model the blob
  does not list never ran. Registration now brings the service up for the policy in force,
  throttled so an unreachable blob does not turn every registration into an outbound request.

  **The related-device lookup is bounded.** `/admin/users/:userId/anomalies` read every
  `auth_events` row a user had ever produced to derive their distinct addresses and agents, then
  turned those into an `IN` list of the same unbounded size, which a long-lived account can push
  past the bind-parameter ceiling. It reads recent activity and caps the identifiers.

  **Membership values are deduplicated before the cap.** Slicing to fifty first let repeats
  consume the whole allowance and silently discard a distinct scope behind them.

### Patch Changes

- eda0725: A double submitted registration answers `200` and continues the flow instead of `500`.

  `register` checks for an existing user and then creates one, in two statements. Double
  clicking Register is enough for both requests to pass the check and reach `User.create`.
  The loser violated the unique index on `users.email` and fell into the catch-all, so the
  person who had just created an account was told the registration failed, a
  `registration_failed` event was recorded against a null user for a registration that had
  succeeded, and a client that retries on `500` sent the whole flow again. The per-identity
  rate limiter does not help, since five attempts per fifteen minutes does not serialise two
  that arrive in the same instant.

  The unique violation now re-reads the account and continues down the existing-account
  path, which is what the state actually is by then: an ephemeral token and an email OTP for
  the account that exists. Nothing changes for a caller that was not racing, and a violation
  that is not this address, which the unique index on `phone` is the only other candidate
  for, still answers `500`.

- e57a42d: `POST /admin/users` answers `409` rather than `500` when the address is already taken and
  the duplicate arrives as a race.

  The handler looks for an existing email and then creates, which are two statements. Two
  administrators creating the same address at once both pass the lookup, and so does a client
  retrying a request that had already succeeded after a timeout. The loser violated the unique
  index on `users.email` and was told the create failed, when in fact the account exists,
  which invites another attempt that fails the same way.

  The unique violation now answers the `409 { "error": "User already exists" }` the sequential
  duplicate already gets. The index also covers `phone`, which the lookup never checked, so a
  duplicate phone number answers `409` now instead of `500`. Any other failure still answers
  `500`.

- 4a69d91: Adding an organization member twice at once answers `409` rather than `500`.

  `addMember` checks for an existing membership and then creates one, in two statements with
  no transaction between them. Two administrators acting on a newly invited person, or one
  client retrying after a timeout, both pass the check and both insert. The unique index on
  `organization_memberships (organization_id, user_id)` refuses the second, and with no
  handler for it the error reached the generic handler as `500 { "error": "Internal server
error" }`.

  That duplicate now answers the `409 { "error": "User is already an organization member" }`
  the sequential case has always answered. Any other failure still reaches the generic
  handler unchanged.

- 3bbf10b: Turning on attestation at runtime now takes effect immediately rather than up to five
  minutes later.

  `initializeMetadataService` stamped its retry throttle on entry, before the early return
  for a deployment that does not ask for attestation. A instance booting under
  `attestation: 'none'` therefore recorded an attempt it never made, and
  `ensureMetadataServiceReady` declined to retry until the interval elapsed. An
  administrator who patched `authenticator_policy` to `direct` shortly after boot got the
  permissive half of the policy in the meantime: a credential that could not be traced to a
  manufacturer was still refused, but the metadata lookup that refuses a model the blob does
  not list never ran, and `attestationVerified` was recorded false on credentials that would
  have verified.

  The stamp now sits with the `MetadataService.initialize` call it is meant to throttle. A
  path that decided there was nothing to do no longer spends the budget, and neither does a
  config read that failed before reaching the network.

- 7c7e9d8: OAuth provider edits log once, from the code that commits them.

  The three handlers each logged their own line after `editProviders` returned, while the
  comment explaining why interpolating a caller-supplied provider id into a log line is safe
  sat above an unrelated type declaration. That comment is the recorded reasoning behind
  three dismissed CodeQL `js/log-injection` alerts, so it has to be findable by whoever
  changes the code it describes.

  The line now lives in `editProviders`, next to the audit event, with the reasoning on it.
  Its wording changes from `Created OAuth provider <id>` to `OAuth provider <id> created`,
  since the verb is taken from the same audit record the event uses. Nothing else changes:
  same level, same trigger, no response or contract effect.

- 7358dab: Creating two organizations with the same name at once now suffixes the slug instead of
  answering `500`.

  `buildUniqueSlug` ran before the transaction that creates the organization, so the check
  it exists to perform was not serialised against a concurrent create. Two requests for
  "Acme" both found `acme` free and both returned it; one insert committed and the other
  violated the unique index on `organizations.slug`, which nothing handled, so the caller
  saw `500 { "error": "Internal server error" }` where `acme-2` was the intended answer.

  Resolving the slug inside the transaction would not have fixed it, because a slug that
  does not exist yet has no row to lock, so the index is the only thing that actually
  serialises this. The retry is therefore driven by the violation: a slug collision rolls
  back, reads the now committed list and takes the next suffix, up to five times before the
  error surfaces. Any other failure is unchanged.

- 0bf4796: Fix four defects found in a review of `src`, all of them in how the service is
  configured and started rather than in how it authenticates.

  **The container healthcheck asks the port the server was told to use.** It probed a
  hardcoded 5312 while `server.ts` binds `process.env.PORT`, and `.env.example` invites an
  operator to set that variable. Setting it to anything else left the probe hitting a closed
  port, so Docker marked the container unhealthy and an orchestrator restarted it, in a loop,
  while the API served correctly.

  **`magic_link_redirect_uris` can be set from the environment.** It was the one system config
  key with no entry in `SYSTEM_CONFIG_ENV_MAP`, so the only control over where a magic link may
  send someone could not be set at deploy time and had to be applied through the admin API
  after every fresh install. It now has a variable, a parser and a default, and a test asserts
  the map covers every key the schema defines, so the next key added upstream is caught here
  rather than by an operator who cannot configure it.

  **`/health/version` stops reading `package.json` on every request.** The value cannot change
  while the process runs, and that endpoint takes no authentication, so each caller was paying
  for a synchronous file read and a parse on the event loop. It is read once, and resolved
  relative to the module rather than `process.cwd()`, which is not the repository root for a
  process started elsewhere.

  **The model loader filters on real extensions.** Its test asked whether each file ended with
  its own extension, which is always true, so it excluded `index` and nothing else: every other
  file in the directory was imported and required to default export a model initialiser.
  Nothing broke only because the build emits no declarations or source maps. Turning either on,
  or adding a shared types file next to the models, would have failed startup with an error
  naming the file but not the reason.

- 27ae33e: A bearer refused at the auth gate now leaves an audit record when the token was one this
  server issued.

  `verifyBearerAuth` refuses a request before any handler runs, and that refusal reached
  the application log and nothing else, so a caller presenting the wrong kind of token at a
  protected route left no durable trace. Moving passkey enrollment behind an access session
  made that specific: an ephemeral token offered at `/webauthn/register/start` is the
  account takeover probe the gate exists to stop, and refusing it was invisible.

  The new `bearer_token_failed` event is written when the presented token verifies against
  this issuer's keys but its `typ` is not the one the route requires. It carries the
  expected and presented types, the matched route pattern and the token's subject, with
  `userId` left null because a refused token has established no principal.

  Deliberately narrower than any 401. A missing, malformed, expired or unsigned credential
  costs a caller nothing to produce, and recording those would let one scanner, or one
  signing key rotation, bury the rows that name a real attempt. Widening it waits on audit
  retention (#173).

  Nothing changes on the wire. The refusal answers the same 401 in the same place, and the
  event is only visible to operators through the admin and internal event views, where
  `bearer_token_failed` is a new value of the auth event type.

- 1fd1eef: Refresh token reuse detection can no longer be defeated by racing it.

  Rotation read the session, checked it had not already been rotated, created the replacement
  and linked the two, in four statements with no transaction, row lock or conditional write.
  Two refreshes carrying the same token both passed the check and both wrote the link, and
  the second write won. Both callers ended up with working refresh tokens, and one
  replacement was live while reachable from nothing, so the chain revocation that reuse
  detection triggers walked straight past it. Someone who copied a refresh token and raced
  the legitimate client kept a session that the revocation triggered by that theft could not
  reach, until its own absolute expiry.

  The link is now claimed conditional on it still being unset, in one statement the database
  serialises. The rotation that loses revokes the replacement it made, reloads the session so
  the chain walk follows the link the winner wrote, revokes the chain from there and answers
  `401 refresh_token_reused`, which is what an already rotated token has always answered.

  Two legitimate refreshes racing each other now end the session chain, the same as
  presenting a rotated token twice in sequence. A client that fires concurrent refreshes of a
  single token will sign its user out.

- 386fc10: Every route now documents the `429` and `500` it can actually answer with.

  `openapi.json` contained zero `429` responses while seventeen routes carry a per-flow
  limiter and every route sits behind the global one, so a rate limited response was
  reachable everywhere and documented nowhere. The same was true of the `500` from the
  top-level error handler on the routes that did not declare one. `src/generated/api.ts` is
  emitted from the spec and committed, so a consumer reading it, or generating their own
  client, got a response union that could not see either case.

  `defineRoute` now adds both to every route it registers, the way it already adds the `400`
  validation response, and a route that declares one of them itself keeps its own. Both are
  the canonical `{ error }` body, which is what the limiters and the error handler actually
  send.

  Documentation only. Nothing about how a request is handled or answered changes: these
  responses feed the OpenAPI registry, not the runtime response validation, which still
  reads only what a route declares.

## 0.10.0

### Minor Changes

- d781548: Ship admin dashboard v0.5.0 in the API image.

  `SEAMLESS_ADMIN_DASHBOARD_REF` moves from v0.4.0 to v0.5.0, so the SPA served at `/console` picks
  up that release. The events table now names the acting administrator separately from the subject
  of an administrative action, and the device-replacement recovery collects identity proofing (the
  confirmation method, an evidence reference, and an approver for the remote exception) before it
  prepares the replacement, matching what this API already records and requires.

  The ref is a release tag rather than a floating branch, so the dashboard only changes when this
  value does.

- eedbf82: Drop `sessions.refreshTokenHash`.

  The previous release stopped writing and reading the column and dropped its `NOT NULL`. This
  one removes it, along with the field on the model.

  Deliberately a separate release rather than a follow-up commit in the same one. An instance
  still running the version that writes the column will insert a session during a rolling
  deploy, and if the column is already gone that insert fails, which means every sign-in fails
  for as long as both versions are running. The column has to stop being written in one release
  and disappear in a later one, and this is the later one. Do not squash it back into the
  release that stopped writing it.

  Nothing reads the value, so there is nothing to migrate. The `down` restores the column as
  nullable rather than `NOT NULL`, because the values are gone and there is no backfill that
  would mean anything.

## 0.9.0

### Minor Changes

- 79b0300: Fix a second set of defects found in a review of `src`.

  **TOTP step-up had no brute-force control at all.** Three controls exist and none
  applied to `/totp/verify-mfa`. It checked no lockout, recorded `mfa_otp_failed`, which was
  absent from the lockout failure types so the counter never moved, and sat on the one router
  that carried no rate limiting. Under the global limiter alone that is roughly 72,000 guesses
  a day against three accepted counters in a million, so anyone holding a valid access token
  could expect to land a step-up code within days. Step-up gates device replacement recovery,
  which strips passkeys and disables TOTP. The lockout policy now binds there, a failed second
  factor counts toward it, and every TOTP route that accepts a code carries the same per-IP and
  per-identity limiters the other code-checking endpoints use.

  **Refresh tokens no longer go through bcrypt.** A refresh token is 32 random bytes, so a work
  factor bought no resistance and cost roughly half a second of CPU per refresh across a hash
  and a compare. The keyed fingerprint in `refreshTokenLookup` is what authenticates it, and it
  is now compared in constant time after the lookup. `refreshTokenHash` is no longer written or
  read; a migration drops its `NOT NULL` rather than dropping the column, so a rolling deploy
  where older instances still write it keeps working, and a later release removes it.

  **`sessions.userId` is indexed.** Every other table queried by user had one. This table did
  not, and it is read by user on every sign-in for the concurrent session limit, on every
  session list and logout-all, and by four admin handlers, against a table that gains a row on
  each rotation and is never pruned.

  **The dashboard's active session count meant something.** It filtered only on `revokedAt`
  being null, and rotation leaves the superseded row unrevoked, so the number counted every
  session a user had ever refreshed into existence and only ever grew. It now applies the same
  three conditions every other active-session query uses. The passkey count also matches its
  event type exactly instead of by `LIKE` wildcard.

  **The security anomaly query is bounded.** It selected every failure and suspicious event in
  a 24 hour window with no limit, and `request_suspicious` is recorded for every unmatched
  route, so a scanner alone could make that set arbitrarily large. It now returns the most
  recent 200.

  **Direct messaging keys off the right environment check.** `shouldBypassDirectMessaging`
  tested `NODE_ENV === 'development'`, so a staging, CI or unset environment tried to reach a
  real provider and failed the request that triggered it. It now asks whether this is
  production, like every other environment gate. The messaging service is also built once
  rather than per message, which was constructing a provider client per channel on every OTP.

  **TOTP enrollment no longer accumulates pending secrets.** Each start inserted a row and
  consumed none, so repeated calls grew the table without limit and left every superseded
  secret enrollable. Outstanding pending credentials are cleared first, as the WebAuthn
  challenge service already does.

  Also: `randomBuffer` was duplicated between `utils/totp.ts` and `services/totpService.ts`,
  and both copies carried a fallback for `crypto.randomBytes` returning something other than a
  Buffer, which it never does. The shared test double did return a bare object, so the
  production fallback existed to satisfy an inaccurate mock; the double now returns a real
  Buffer and the fallback is gone. `createOAuthState` returns the payload alongside the signed
  value, so the caller no longer verifies a token it just signed to read back fields it had
  just set.

- ec29f65: Update `@seamless-auth/types` to 0.19.0 and adopt what it adds.

  Two schema changes come in with the bump, which spans 0.17.0 to 0.19.0.

  **`authenticator_policy.syncedPasskeys` now defaults to `allow` in the shared schema.**
  This API already made that change for itself in 0.8.0, defaults and migration included, so
  nothing about how an instance behaves moves here. What changes is the published contract:
  `openapi.json` and the generated types stated `block` while the server did `allow`, and they
  now agree.

  **`magic_link_redirect_uris` is honoured rather than accepted and ignored.** The key arrived
  in 0.17.0 of the shared schema, which means the admin system-config API started accepting it
  the moment this bump landed, since the patch schema refuses unknown fields. Nothing read it.
  An operator could set a magic link redirect allowlist, receive a success, and still have
  every destination validated against `origins`. A redirect control that reports success and
  does nothing is worse than one that is absent, so `resolveMagicLinkUrl` now matches against
  it.

  Entries are matched exactly, which is the point of the key: it exists for destinations whose
  origin cannot be compared, such as a custom application scheme like `myapp://auth` or a
  universal link on a host that should not also be a WebAuthn origin. The list is empty by
  default and an empty list falls back to comparing against `origins`, so a deployment that
  sets nothing sees no change. A deployment that does set it is opting into an exact allowlist
  and its `origins` no longer apply to magic links.

  `openapi.json` and `src/generated/api.ts` are regenerated. The committed document also still
  carried `info.version` `0.7.4`, which regeneration corrects to the released version; the
  contract test ignores `info`, so it had gone unnoticed.

- eaf0e21: Fix a set of authentication defects found in a review of `src`.

  **`/webauthn/login/finish` answers a failed assertion.** `verifyAuthenticationResponse`
  returns `verified: false` rather than throwing when a signature does not check out, and the
  handler had no branch for it, so the request received no response at all and the connection
  was held until something timed it out. It now answers `401` and records
  `webauthn_login_failed`, so the attempt also reaches the lockout counter.

  **A rotated session no longer revokes the chain it was rotated into.** Presenting a
  pre-rotation access token, which stays valid until it expires, walked `replacedBySessionId`
  forward and revoked the session that had just been issued, signing the user out everywhere
  over an ordinary in-flight request. Refresh token reuse is still detected on `/refresh`,
  where the reused credential is the refresh token itself.

  **`/refresh` refuses a revoked user.** The session owner was loaded without the `revoked`
  filter every other auth path applies, so a revoked account kept rotating refresh tokens
  indefinitely and its session chain never died.

  **The stored refresh token hash is verified.** `findRefreshSessionByToken` matched only the
  HMAC lookup column, so the bcrypt hash was written on every rotation and never read.
  Hashing also moves off the synchronous bcrypt call, which stalled the event loop for every
  other request on the process during each sign-in and refresh.

  **`/otp/verify-email-otp` applies the lockout policy.** It issues a session for an already
  verified account, so an account locked out of `/otp/verify-login-email-otp` could still
  authenticate through it. It is deliberately not gated on the login method policy: email OTP
  is how registration proves an address, whether or not the deployment offers it as a way to
  sign in. `/otp/verify-phone-otp` now records `verify_otp_failed`, so those attempts reach
  the audit trail and the lockout counter as its three siblings already did.

  **`/registration/register` no longer reveals whether an email is registered.** A mismatched
  email and phone answered `409`, which told an unauthenticated caller that the address
  existed and reopened on this endpoint the enumeration oracle `/login` goes to some length to
  close. Every combination now answers with the same `200` shape, the mismatch is recorded in
  the audit trail for operators, and a phone held by another account is never attached.

  Also fixed: the JWKS handler gated on `NODE_ENV === 'development'` while the signing key
  gates on `!== 'production'`, so a staging or CI instance signed with the dev key and could
  not publish it; `createUser` stored the email without normalising case, creating an account
  that could never sign in; the slow-down delay grew on total hits rather than the excess over
  the threshold, holding the first throttled request for `delay_after` seconds and growing
  without a ceiling; an unset `API_SERVICE_TOKEN` turned any request carrying the trusted
  client IP headers into a 500; account deletion reported success without awaiting the
  deletes; and OTP audit writes were discarded rather than awaited and logged without the user
  they belonged to.

- 4989a6c: Default `authenticator_policy.syncedPasskeys` to `allow`.

  This reverses the default shipped in 0.8.0. `block` refuses any credential that
  is backup eligible, and every iCloud Keychain and Google Password Manager passkey
  is one, so a stock instance refused the passkey a normal laptop or phone actually
  offers. A fresh `seamless init` came up unable to complete a single registration,
  on hardware the operator had no way to change. That is a posture to be chosen,
  not inherited.

  A deployment that issues its own authenticators still sets `block`, and it now
  reads as the deliberate choice it is:

  ```json
  AUTHENTICATOR_POLICY={"syncedPasskeys":"block", ...}
  ```

  **What changes on upgrade.** `bootstrapSystemConfig` only applies a default when
  the row is absent, so 0.8.0's seeded `block` would otherwise outlive this release
  on every existing install. A migration flips it, and only on rows nobody chose:
  `authenticator_policy` with `updatedBy IS NULL`. A deployment that set `block`
  through the admin API keeps it, and one that set it through
  `AUTHENTICATOR_POLICY` has it re-applied from the environment on the next boot.
  If you want the 0.8.0 behaviour, name the field.

  Nothing else moves. The judgement is still made on backup eligibility rather than
  current backup state, the refusal is still
  `403 { "error": "synced_passkey_not_allowed" }`, and existing credentials are
  untouched either way.

- af7e900: Return `returnTo` from the OAuth callback, and refuse a scheme that cannot be a link
  destination.

  `/oauth/:providerId/start` has accepted a `returnTo` since OAuth landed. This service
  validated it against the configured origins and signed it into the state, and nothing ever
  gave it back, so a client that asked to be returned somewhere had no way to learn where and
  the validation changed nothing observable. `/oauth/:providerId/callback` now includes it in
  the success body.

  The value comes out of the signed state rather than the callback request, so it is the one
  accepted at `/start` and not one introduced at the end of the round trip. It is absent when
  the caller asked for nothing.

  `@seamless-auth/types` moves to 0.20.0, which carries the response field and moves both
  `returnTo` fields from `z.url()` to `RedirectTargetSchema`. `z.url()` accepts
  `javascript:alert(1)` and `data:text/html,...`, and a client navigates to whatever comes back
  out of this flow, so it is the same sink a magic link destination is. `/start` now refuses
  those schemes outright. Nothing was exposed before this: `allowedReturnTo` compares origins
  and such a URL has none that matches, so it was already dropped. The refusal is now stated
  once in the schema instead of depending on a downstream check to fall the right way.

  `issueSessionAndRespond` takes an optional `extraFields` so a flow can add to the session
  response without session issuance knowing which flow reached it. Each route still validates
  its own response against its declared schema.

  `openapi.json` and `src/generated/api.ts` are regenerated. Additive: a client that ignores
  the new field is unaffected.

## 0.8.0

### Minor Changes

- 0e6664d: Give WebAuthn challenges their own store, with an expiry and one-time use.

  Challenges lived in a single `users.challenge` column shared by registration,
  login and step-up. Three consequences, all fixed here:

  - **Flows clobbered each other.** Starting a login invalidated a registration
    already in flight for the same user, and a second tab invalidated the first.
    Challenges are now keyed by user and flow, so registration, login and step-up
    can be outstanding at once.
  - **Nothing expired.** The column had no lifetime, so a challenge stayed valid
    until some later flow happened to overwrite it. The `timeout` in the credential
    options is only a hint to the browser and was never enforced. Challenges now
    expire server side after five minutes, comfortably longer than that hint so no
    legitimate ceremony is cut short.
  - **A challenge could outlive its ceremony.** It is now spent when verification
    reads it, before anything else can fail, so an attempt that fails leaves
    nothing redeemable behind.

  A magic link completing also spends any half-finished WebAuthn ceremony for that
  user, preserving what the old defensive clear did.

  `users.challenge` and `users.challengeContext` are no longer read or written.
  They are left in place so this release can be rolled back, and should be dropped
  in a follow-up once it has run in production.

- 8b74a80: Support attestation, and validate it against the FIDO Metadata Service.

  Registration hardcoded `attestationType: 'none'`, so authenticators never
  identified themselves and there was nothing for the FIDO Metadata Service to
  validate. FIDO Server Requirements v2.3 requires a server to validate
  attestation certificate chains and to support validation through that service.

  `authenticator_policy.attestation` now chooses. `none` stays the default, which
  suits a consumer deployment: attestation identifies a user's hardware and most
  relying parties have no use for it. `direct` requests a statement, and the
  metadata service is prepared at startup so the attestation verifiers validate
  against it.

  `authenticator_policy.requireKnownAuthenticator` decides what happens to an
  authenticator the metadata service does not list. False, the default, registers
  it anyway; true refuses it.

  Credentials now record `attestationFormat` and `attestationVerified`, so an audit
  can tell an unattested credential from one whose attestation was actually
  checked. Neither is recoverable after the fact, so existing credentials report
  neither.

  The metadata service never blocks startup. A blob that cannot be fetched is a
  degraded state, not a reason an authentication server should refuse to start, so
  it is logged and registration continues without metadata validation.
  `requireKnownAuthenticator` is deliberately not honoured in that state, because
  refusing every registration on a transient network failure is worse than the risk
  it guards against.

  Changing `attestation` needs a restart, because the metadata service is prepared
  once at boot.

  Requires `@seamless-auth/types` 0.14.0.

- 365bc95: Read the JWKS public keys document under one name, and document rotation properly.

  **Fixes a deployment trap.** `validateEnvs.sh` required `JWKS_PUBLIC_KEYS`, and the
  configuration reference and `.env.example` named only that, but token verification read
  `SEAMLESS_JWKS_PUBLIC_KEYS`. A deployment that set exactly what this API asked for
  started cleanly and then threw on every JWT verification, because
  `getPublicKeyByKid` could not find the secret. The failure arrives at the first
  authenticated request rather than at boot, which is the worst place for it.

  Everything now uses `SEAMLESS_JWKS_PUBLIC_KEYS`: the entrypoint check, the
  `/.well-known/jwks.json` handler, the configuration reference, and `.env.example`.

  **Breaking for anyone setting only the unprefixed name**, who is already broken and
  does not know it. After this they fail to start, with the variable named, instead of
  serving a deployment that cannot verify a token it just issued.

  **Rotation is documented rather than implemented.** The acceptance criteria in the
  rotation issue are met by the read path that already exists: the document is a list,
  every key in it is published and can verify, and only the active kid signs. What was
  missing was a written procedure, which `docs/production-operations.md` now carries as
  the three-step overlap (add, flip, retire), including why the steps cannot be
  collapsed and why key ids must be environment-variable safe.

  The server deliberately does not rotate its own keys. It has no secret-store write
  path, and environment variables are fixed for a process's lifetime, so a server that
  rotated could not observe the result without a restart it cannot trigger. The document
  belongs to whatever manages the secrets.

  Accordingly the empty `ensureKeys()` production branch is removed, along with
  `initKeys`, their specs and the dev-stack invocation. It advertised a runtime rotation
  capability that is not going to exist, and its development branch wrote a keypair to
  `./keys` that nothing has ever read: `signingKeyStore` keeps dev keys under
  `./keys/dev` and generates them lazily.

- 642b823: Allow hardware security keys to be enrolled.

  `GET /webauthn/register/start` pinned `authenticatorAttachment` to `platform`, which
  hid roaming authenticators from the browser picker entirely, so USB and NFC security
  keys could not be registered at all. Only built-in authenticators (Touch ID, Windows
  Hello, Android biometrics) were reachable.

  Registration now leaves the attachment unset by default, so the browser offers both
  kinds. Callers that want to narrow the picker can pass `?attachment=platform` or
  `?attachment=cross-platform` on `register/start`; anything else is rejected with a 400.

  This changes the default enrolment experience: users who previously saw only the
  built-in authenticator will now also be offered a security key. Deployments that
  genuinely want the old behaviour should pass `?attachment=platform`.

- fdf9613: Correlate audit events to the session they happened in.

  Audit events gain `session_id`, and `GET /admin/auth-events` accepts a
  `sessionId` filter, so a suspicious session can be turned into its event history
  and an event traced back to the session it came from.

  The session is read from the request rather than passed at each of the 135 log
  call sites. The bearer middleware already sets it for any access-token call, so
  authenticated events correlate without any of those sites changing, and anything
  before a session exists stays null. A caller can still name a session
  explicitly, which is what an administrator acting on someone else's session
  needs.

  The column is nullable and not backfilled. The session for historical events is
  unrecoverable.

  Requires `@seamless-auth/types` 0.11.0.

- 30c3971: Record who performed an administrative action.

  Audit events gain `actor_user_id`. An administrator acting on someone else's
  account is now recorded with the target in `user_id` and the administrator in
  `actor_user_id`, so the trail no longer reads as though the user did it to
  themselves. `GET /admin/auth-events` accepts an `actorUserId` filter, which
  answers "what did this administrator do" rather than only "what happened to this
  user".

  Two administrative actions that previously wrote no audit event at all now write
  one:

  - Deleting a user through the admin API
  - Revoking every session for a user

  The user deletion is now awaited before the response, so a failure surfaces as a
  500 rather than a success with the account still present, and the audit event
  records a deletion that actually happened.

  The column is nullable and not backfilled. The actor for historical events is
  genuinely unknown, and inventing one would be worse than leaving it empty.

  Requires `@seamless-auth/types` 0.10.0.

- c60c3e3: Answer a schema validation failure with the documented error body instead of a raw
  `ZodError`.

  **Behaviour change to the error contract.** A request that fails its route's `params`,
  `query` or `body` schema was refused with `res.status(400).json(error)`, passing the
  `ZodError` straight to the serializer. That produced
  `{ "name": "ZodError", "message": "<the issues, JSON encoded into a string>" }`, which
  has no `error` key at all. Every route declares `400: ErrorSchema`, where `error` is
  required, so the response violated the contract the route published for itself, and a
  client had nothing stable to branch on.

  Nothing caught it. The response schema check is installed by the handler wrapper, and
  validation fails before that wrapper runs, so the mismatch was never even logged.

  For a consumer the practical effect was worse than a missing code. The React SDK reads
  `error` and falls back to `message`, so with no `error` present, `registerPasskey()`
  surfaced the entire encoded issue list as `error.message`, ready to be rendered to a
  user by an app doing the documented thing with an unrecognised failure.

  Validation failures now answer with:

  ```json
  {
    "error": "invalid_request",
    "message": "Request failed schema validation.",
    "details": { "issues": [{ "path": ["attachment"], "code": "invalid_value", "message": "..." }] }
  }
  ```

  `error` carries the stable code. `details` names the rejected fields, following the same
  reasoning as `AdminValidationErrorSchema`, which exists because a plain error schema
  would strip that list before it reached the caller. Issues are mapped field by field
  rather than passed through, so a refusal does not echo the submitted value back.

  `defineRoute` now declares `ValidationErrorSchema` as the `400` for any route that
  validates a request, so `openapi.json` documents the response that validation actually
  returns. A route that already declares a richer `400` keeps it. `error` stays required
  everywhere, so a consumer reading only that field is unaffected, and `details` is
  additive.

  A throw that is not a `ZodError` is passed to the error handler rather than being
  reported as a bad request, since it means a server fault rather than a malformed
  request.

- 40e17ca: Refuse synced passkeys by default, and let a deployment restrict authenticator models.

  **Breaking. Read this before upgrading.**

  `authenticator_policy.syncedPasskeys` defaults to `block`. A multi-device
  credential is synced by a platform password manager, so its private key exists
  somewhere outside the authenticator that created it. **Every iCloud Keychain and
  Google Password Manager passkey is one.** On upgrade, a deployment relying on
  platform passkeys stops enrolling them and registration answers
  `403 { "error": "synced_passkey_not_allowed" }`.

  To keep the previous behaviour:

  ```json
  AUTHENTICATOR_POLICY={"syncedPasskeys":"allow", ...}
  ```

  This closes the gap between what the product did and the design position it was
  documented as holding, which was blocked by default with the agency able to
  enable. Existing credentials are unaffected; this governs new registrations.

  The decision is made on backup **eligibility** rather than current backup state.
  A credential that can leave the device is the exposure whether or not it already
  has, and judging on current state would let one register while unsynced and sync
  afterwards.

  Also adds `aaguidAllowList` and `aaguidDenyList`, which restrict which
  authenticator models may register. The deny list is applied first, so a model can
  be excluded even when a broad allow list would admit it. Both need
  `attestation: 'direct'` to mean anything, since an authenticator that was never
  asked to identify itself reports no usable AAGUID; an allow list set without it
  refuses everything, and the server says so at startup rather than leaving it to
  be discovered one failed enrolment at a time.

  Refusals are distinguishable, `synced_passkey_not_allowed` and
  `authenticator_not_allowed`, and each is recorded as a failed registration with
  the reason.

- 1f5d98c: Require identity proofing on admin-assisted device replacement.

  **Breaking.** `POST /admin/users/:userId/recovery/device-replacement` now
  requires a `proofing` object and answers 400 without one:

  ```json
  {
    "proofing": {
      "method": "in_person",
      "evidenceRef": "TICKET-1042"
    }
  }
  ```

  `method` is `in_person` or `remote_exception`. A remote exception is refused
  unless it names an `approver`, so taking the weaker path is deliberate and
  attributable. `evidenceRef` is a pointer such as a ticket number, not the
  evidence itself, because it is written to the audit trail where identifiers are
  redacted.

  This endpoint revokes every session, removes every passkey and disables TOTP. It
  previously recorded nothing about how the operator established who they were
  talking to, which made a recovery impossible to review afterwards.

  The audit event now carries the proofing record and the acting administrator.
  The acting admin currently rides in event metadata; it moves to a first-class
  column when `auth_events` gains one.

  Callers sending an empty body and relying on the clearing defaults must now send
  proofing. Those defaults are unchanged. Requires `@seamless-auth/types` 0.9.0.

- 09d3df3: Ask for exactly the user verification that will be enforced.

  Registration advertised `userVerification: 'preferred'`, telling the
  authenticator verification was optional, and then rejected a response that
  skipped it, because SimpleWebAuthn's `requireUserVerification` defaults to true
  and this server never set it. A user on an authenticator that skips verification
  completed the whole ceremony and failed at the last step, having never been asked
  to verify. Authentication separately asked for `required`, so the two halves
  disagreed.

  `authenticator_policy.userVerification` now drives both, for registration and
  authentication, so what the browser is asked for and what the server accepts come
  from one value and cannot drift. It accepts `required`, `preferred` or
  `discouraged` and defaults to `required`.

  The default does not change what is accepted, since that was already enforced. It
  changes what is asked for, so an authenticator is told to verify rather than
  being allowed to skip and be rejected afterwards.

  Step-up deliberately still requires verification regardless of the policy. It
  exists to re-verify the human, and without verification it is a second signature
  from a key the session already proved it holds.

  Requires `@seamless-auth/types` 0.13.0.

- d78bfc1: Refuse a request from an origin that is not allowlisted, instead of running it.

  The CORS origin callback rejected an unknown origin by returning `false` rather
  than an error, so the handler that exists to turn a rejection into a `403` keyed
  off an error message that was never raised and could not fire. What actually
  happened was that `cors` omitted the `Access-Control-Allow-Origin` header and
  called `next()`: the route ran, and only the browser discarded the response. For
  an authentication server that is the wrong way round, since a disallowed origin
  should not be able to make the server act.

  An unlisted origin is now refused with `403 { "message": "CORS policy does not
allow this origin." }` before the route runs, preflights included.

  Two kinds of request are deliberately still allowed. One carrying no `Origin`
  header at all, which is every server adapter, backend and command-line caller.
  And a same-origin request: a browser sends `Origin` on every state-changing
  request, same-origin ones included, so without this the admin console at
  `/console` would need its own host in `APP_ORIGINS` despite being served by this
  very process. That comparison is on host rather than scheme, so it does not
  silently depend on `TRUST_PROXY` being set behind a TLS-terminating proxy.

  The refusal no longer sets an `Access-Control-Allow-Origin` header naming the
  first allowed origin, which disclosed part of the allowlist to a caller that was
  not on it and helped the browser not at all. It is recorded as one
  `request_suspicious` event carrying the real client address and user agent, with
  the rejected origin in an `origin` metadata field rather than in `ipAddress`.

- e58ef6c: Stop recording a WebAuthn registration success before anything is registered.

  `GET /webauthn/register/start` logged `webauthn_registration_success` at the end
  of options generation, before the client had done anything and before any
  credential existed. Every abandoned or failed registration produced a success
  event, so registration counts, dashboards and anomaly detection were all
  measuring the wrong thing. Because outcome is derived from the `_success`
  suffix, those events were also counted as successful WebAuthn activity in the
  metrics.

  Issuing options now logs `webauthn_registration_challenge`, matching
  `login_challenge` on the login path. It categorises as `webauthn` with outcome
  `other`, so it no longer inflates the success figures. The real
  `registration_success` stays where it belongs, on verified registration in
  `/webauthn/register/finish`.

  `webauthn_registration_success` is removed from the declared event types, since
  it is now emitted nowhere and this repository deliberately prunes types nobody
  writes so consumers do not filter and alert on names that never arrive. Stored
  events keep that type and remain readable and filterable by exact type; they are
  no longer swept into the `webauthn` category filter.

- 15005f2: Make session lifetimes configurable, and give the idle bound a chance to fire.

  Session expiry came from two hardcoded constants, both one day. Because they
  were equal, `idleExpiresAt` and `expiresAt` always landed on the same instant,
  so the idle bound could never fire before absolute expiry. In practice there was
  no idle timeout at all, despite the session model carrying the column and the
  lookup queries filtering on it.

  Two changes:

  - The absolute session lifetime now comes from `refresh_token_ttl`, which
    already existed and was already reported to clients as `refreshTtl`. It was
    not previously applied to the session row, so an instance with
    `REFRESH_TOKEN_TTL=30d` told clients thirty days and expired the session after
    one. Setting it now does what it says.
  - The idle bound comes from the new `session_idle_ttl`
    (`SESSION_IDLE_TTL`), default `8h`.

  **Behaviour change.** On stock configuration a session that goes unrefreshed
  now ends after 8 hours rather than 24. Any client refreshing normally is
  unaffected, because rotation resets the bound and access tokens are far shorter
  lived; only genuinely idle sessions end sooner. Instances that want the previous
  behaviour can set `SESSION_IDLE_TTL=1d`, and deployments with a stricter posture
  typically want 15m to 30m.

  An instance that previously relied on `REFRESH_TOKEN_TTL` being longer than one
  day will see sessions live as long as that value now actually says, which is
  longer than before. Check that value if it was set to something large on the
  assumption it was inert.

  Requires `@seamless-auth/types` 0.8.0.

- 6ff06c4: Add the FIDO2 conformance test interface behind an environment flag.

  The FIDO2 conformance test tools drive a server through a fixed message interface
  rather than through its own API, so with no such surface conformance
  self-validation could not be run at all. That is the first gate of FIDO Functional
  Certification, and the only part of it reachable without an assessor, a customer or
  a sponsoring agency.

  Four paths now serve that interface under `/conformance`, and only when
  `FIDO_CONFORMANCE_MODE=true`. The flag is refused under `NODE_ENV=production`,
  matching `DISABLE_AUTH_RATE_LIMITS` and `ALLOW_UNCREDENTIALED_DELIVERY_SECRETS`.
  With the flag unset nothing is registered: the routes never reach Express, never
  reach the OpenAPI document, and the paths answer the ordinary 404. Enforcement is
  in the tests, not in the documentation, because the surface takes no
  authentication, issues no sessions, honours whatever attestation conveyance the
  caller asks for instead of the deployment policy, and is expected to accept
  malformed input.

  What a run validates is the shipping WebAuthn verification: the same library calls
  the real controller makes, the same advertised algorithm list, and the same RP ID
  and origins from `system_config`. Storage is not shared. Conformance users and
  credentials are held in memory, because the tools invent hundreds of accounts and
  replay ceremonies on purpose.

  Three optional variables point metadata verification at the tools rather than the
  production FIDO Metadata Service, which signs its blobs with a different root:
  `FIDO_CONFORMANCE_MDS_URLS`, `FIDO_CONFORMANCE_MDS_ROOT_CERT_FILE` and
  `FIDO_CONFORMANCE_METADATA_DIR`. Conformance mode also brings the metadata service
  up whatever this deployment has configured, since the surface honours the
  conveyance the tools ask for.

- 6658a49: Make `requireKnownAuthenticator` refuse a credential that cannot be looked up,
  and stop claiming attestation was verified when it was not.

  **Behaviour change.** A deployment running `attestation: 'direct'` with
  `requireKnownAuthenticator: true` now refuses a credential that self attests or
  presents no attestation. Authenticators that ship no attestation certificate can
  no longer enrol there. Both settings are off by default, so only a deployment
  that explicitly asked for known authenticators is affected, which is the
  population the change is for.

  The setting only ever set the metadata service to a strict verification mode, and
  that mode is consulted per attestation format, only for a statement carrying a
  certificate chain. Every format requires one except `packed`, which is also
  defined without: a statement the credential signs with its own key. Nothing
  stands behind such a statement and nothing can be looked up for it, so a
  credential presenting one was admitted without the setting ever being consulted.
  An agency that had asked for known authenticators only was getting no
  restriction at all against exactly the authenticators the setting exists to keep
  out. The refusal reuses the existing `authenticator_not_allowed` error, with the
  reason recorded in the audit event.

  The rule applies only under `direct`. Under `none` no credential presents a
  chain, so it would refuse every registration rather than restrict anything, and
  the server now logs that misconfiguration at startup the way it already does for
  an allow list set without attestation.

  `credentials.attestationVerified` is now true only when the metadata service
  actually held a statement for the credential's AAGUID. It was derived from the
  attestation format and whether the service had come up, so a self attested
  credential was recorded as verified against metadata it had never been compared
  to. That field exists so an audit can tell an unattested credential from a
  checked one, and it could not.

  A new nullable `credentials.attestationType` column records `none`, `self` or
  `basic`. The format alone cannot separate the last two, since a
  manufacturer-signed statement and one a credential signed for itself are both
  `packed`. Existing rows are left null; neither value can be recovered after the
  fact.

- c502782: Make `POST /login` non-enumerable with decoy pre-auth tokens.

  **Breaking behaviour change.** `POST /login` no longer returns `401`. An
  identifier with no usable account, which previously meant an unknown identifier,
  an unverified account, or an account with no permitted continuation method, now
  gets `200` with a decoy ephemeral token: real, signed, and indistinguishable
  from one issued to a genuine account.

  A client that branched on `401` to mean "no such user" will now follow the normal
  continuation flow instead, and the failure surfaces at the continuation step, as
  a wrong OTP or an assertion that cannot verify, rather than at login. That is the
  point of the change: there is no longer an answer to give. `@seamless-auth/react`
  and `seamless-cli` already fall back to a default method list rather than reading
  `401` as a terminal state, but any caller that special-cases it needs updating.

  Returning `200` for an unknown identifier is worth nothing unless the next
  request keeps the secret, so all fifteen endpoints that accept a pre-auth token
  now answer for a decoy the way they answer for a real account. OTP sends report
  success without sending. OTP and TOTP verifies fail the way a wrong code fails.
  The magic link request returns its usual "if an account exists" body and the poll
  returns `204` indefinitely. WebAuthn returns a plausible challenge, offering one
  fabricated credential at login start, because a real account with no passkey
  answers `401` there and an empty allow-list would have sorted the decoy into that
  bucket. Policy-dependent branches are reproduced, so a deployment with `email_otp`
  disabled still answers `403 login_method_disabled` for every identifier.

  A decoy derives from one HMAC over the normalised identifier, keyed with the new
  optional `DECOY_SUBJECT_SECRET` (falling back to `API_SERVICE_TOKEN`). The same
  unknown identifier always maps to the same subject, since one that rerolled would
  be an oracle by itself, and the subject is a well-formed v4 UUID that cannot be
  told from a real user id without the key. Nothing is written for a decoy: they are
  issued for any identifier a stranger can type, so persisting them would trade an
  enumeration oracle for a way to fill the disk. There is deliberately no `decoy`
  claim, since anyone can decode a JWT.

  A decoy's account shape is derived alongside its subject rather than fixed:
  about half "have" a passkey and about half a phone, stable per identifier.
  `loginMethods` is filtered by what an account can actually do, so a decoy that
  always claimed the full permitted set would have made any narrower set proof that
  a real account exists. A decoy left with no methods by its derived shape falls
  back to the full set, since a real account with none is itself answered as a
  decoy and an empty list would otherwise be the old `401` in a different costume.

  The new optional `LOGIN_RESPONSE_FLOOR_MS` (default `250`) holds every `/login`
  answer to a minimum. The real path reads more tables than the decoy path, and
  identical bodies arriving at measurably different times still answer the question.
  Set it above the slowest real login the deployment sees, or `0` to turn it off.

  `defineRoute` now refuses to register a route that accepts an ephemeral token and
  declares no decoy responder, so a new pre-auth endpoint cannot silently reopen
  the oracle.

- 1dca9f7: Upgrade to Express 5.

  The HTTP contract is unchanged: every behaviour Express 5 alters by default is
  pinned or restored, so no caller has to adapt. Four things needed real work.

  - **Query validation stopped applying.** Express 5 exposes `req.query` as a
    getter with no setter that re-reads the URL on every access, so the assignment
    in `defineRoute` threw and every route with a query schema answered 404. The
    validated query is now installed as an own property, which is what makes the
    schema's coercions survive into the handler.
  - **The query parser default changed** from `extended` to `simple`, which would
    have read `a[b]=1` as the literal key `a[b]`. Pinned back to `extended` so an
    upgrade here never silently changes how a caller's query string parses. A move
    to the narrower parser stays available as a deliberate change.
  - **A request with no body now arrives as `undefined`** rather than `{}`. Bodies
    are validated as `{}` when absent, so a body-less request still reports its
    missing fields instead of one opaque "expected object, received undefined", and
    `DELETE /admin/users` answers `User not found.` as before rather than throwing.
  - **The SPA history fallback route no longer parsed.** path-to-regexp v8 rejects
    a bare `*`, so `/console/*` is now the named `/console/*splat`.

  Route params are typed through a new `RouteRequest`, since Express 5 widens
  `req.params` to `string | string[]` for the repeatable params this API does not use.

- 429cfd2: Let a deployment choose which authenticators it will enrol.

  Adds the `authenticator_policy` system config key, settable from
  `AUTHENTICATOR_POLICY` as JSON:

  ```json
  { "attachment": "any" }
  ```

  `attachment` accepts `any`, `platform` or `cross-platform`. `any`, the default,
  offers both built-in authenticators and roaming security keys at registration,
  which is what an agency issuing hardware keys needs. Naming one narrows the
  browser picker for every registration on the instance.

  The `?attachment=` parameter on `GET /webauthn/register/start` still works, and
  is now bounded by the policy: a request asking for a kind a pinned policy
  excludes is refused with `400 { "error": "attachment_not_allowed" }` rather than
  silently overriding it. A request that agrees with the policy is fine.

  Existing deployments are unaffected. The key defaults to `{ "attachment": "any" }`,
  which is the behaviour they already had.

  Requires `@seamless-auth/types` 0.7.0, which carries the shared schema.

- fdbaa86: Record which authenticator a credential came from.

  Credentials recorded what an authenticator can do (transports, device type,
  backup state) but not what it is. The AAGUID that `@simplewebauthn/server` hands
  back at registration was discarded.

  It is now stored on the credential and returned on credential responses. That is
  the key the FIDO Metadata Service is looked up by, the key an allow or deny list
  of approved authenticators is expressed in, and what makes "which authenticator
  models are deployed here" answerable.

  An all-zero AAGUID is stored as reported rather than nulled. It means the
  authenticator declined to identify itself, which many platform authenticators do
  unless attestation is requested, and that is a different fact from never having
  recorded one.

  Existing credentials keep working and report no AAGUID. There is no backfill: the
  value was never captured and cannot be recovered from a stored public key.

  Requires `@seamless-auth/types` 0.12.0.

- 6512b4e: Answer a rate-limited request with the JSON error shape.

  Every other `4xx` and `5xx` on this API is `{ "error": "..." }`. A `429` was the one
  exception: express-rate-limit sends a string `message` through `res.send`, which lands
  as `text/html`, so a client parsing error bodies as JSON got a parse failure instead of
  an error.

  Three limiters set that string explicitly. The other six set no message at all and
  inherited the library's own string default, so they were plain text too. All nine sites,
  including the JWKS limiter, now send an object and answer:

  ```json
  { "error": "Too many requests, please try again later" }
  ```

  **Behaviour change:** the `429` body and its content type change. Two consumers were
  already coping with the text form rather than depending on it. `@seamless-auth/core`
  carries a `makeJsonTolerant` shim in `authFetch` that names this case in its comment,
  and `seamless-auth-react` was crashed by it once already. The admin dashboard maps `429`
  to fixed wording and never surfaces upstream text, so it is unaffected.

  The unreachable `message` on the slow-down is removed rather than converted.
  express-slow-down replaces the handler with one that only delays and calls `next`, so it
  never answers a request and that option could never be read.

- 3d21962: Stop an audit write failure from silently disabling account lockout.

  Failed attempts were counted by querying `auth_events`, whose writes swallow every
  error. Any condition that degraded audit writes while leaving the service running
  stopped failures being counted, so lockout silently stopped enforcing on every
  account while authentication carried on. Disk exhaustion, a table lock, a failed
  migration or connection pool exhaustion would all do it, and the absent records
  are the same absent records that would have shown it happening. The practical
  difference was a bounded versus an unbounded guessing attack against a numeric
  OTP.

  Failed attempts now go to their own `auth_failures` table, written separately from
  the audit event and read only by the lockout policy, so losing the trail no longer
  loses the control.

  `getUserLockoutStatus` refuses rather than guessing when it cannot read the
  counter: an authentication the server cannot vouch for gets the same `423` a
  locked account gets.

  Audit write failures are reported where monitoring already looks.
  `GET /health/status` answers `200 { "message": "System up, audit degraded",
"degraded": { "audit": { … } } }` for five minutes after one. The healthy body is
  unchanged, so anything already parsing it is unaffected, and the status stays
  `200` because the service is still serving. That is the defined action NIST
  800-53 AU-5 asks for; a log line nobody reads is not.

  Audit writes themselves still do not throw. 137 call sites await them, many from
  inside error handlers, so failing there would turn a bookkeeping failure into a
  failed request.

- bbb7fac: Report an unhandled server error as 500 rather than 404.

  The first error handler answered the CORS rejection and passed everything else on
  with a bare `next()`. Calling `next()` with no argument from an error handler clears
  the error and resumes at the next **regular** middleware, so the 500 handler directly
  below it was skipped and control landed on the 404. Any unhandled exception was
  therefore reported to the caller as `404 {"error":"Not Found"}`.

  Two consequences beyond the wrong status:

  - **Server faults were recorded against the caller.** The 404 handler logs an
    `AuthEventService.requestSuspicious` event with reason "Request to an unknown
    route." Every internal error was written into the anomaly signal the dashboard and
    the security views read, as suspicious behaviour by whoever happened to send the
    request. That stream is now free of them.
  - **Real errors were easy to miss.** A 500 is alertable. A 404 on an auth API is
    background noise, and this masked a genuine regression through a full test run.

  **Behaviour change:** a request that triggers an unhandled exception now answers
  `500 {"error":"Internal server error"}` instead of `404 {"error":"Not Found"}`. A
  genuinely unmatched route still answers 404, unchanged. Callers that retry on 5xx but
  not 4xx will now retry these. No dependent needed changing: the React SDK does not
  branch on 404, and the admin dashboard already maps `>= 500` to a clearer message than
  the 404 text it was getting.

- 7356602: Bound how many sessions one user may hold at once.

  `max_concurrent_sessions` defaults to no limit, so an instance that predates the
  setting is unaffected. Unlimited is `null` rather than `0`, and `0` is refused,
  because zero would otherwise read as "no sessions allowed" and lock every user
  out of a deployment that meant to remove the cap. `MAX_CONCURRENT_SESSIONS`
  accepts a number, or an empty value, `null`, `none` or `unlimited` for no cap,
  since a deployment template cannot easily unset a variable.

  At the limit a sign-in **succeeds** and the user's oldest session is revoked with
  `revokedReason: 'concurrent_session_limit'`, recorded as a new `session_evicted`
  auth event naming the session that ended. Refusing the new session instead would
  lock a user out of the device in front of them until something they may not have
  access to expires, which for the shared workstations this exists to protect is
  the common case rather than the edge one.

  Enforcement runs before the new session row is created, so the limit counts the
  session about to exist: at a limit of 3 a user holding 3 ends up with 3, not 4.
  Lowering the limit leaves users above it, and each converges on their next
  sign-in, which evicts everything above the cap in one pass. It never throws: a
  session that cannot be revoked is logged and the sign-in continues, because
  failing an authentication over a housekeeping step is worse than briefly
  exceeding the cap.

  NIST 800-53 AC-10. Requires `@seamless-auth/types` 0.17.0, which publishes the
  config key.

- 801f679: Let a magic link request choose where the link lands.

  The link was always built from one tenant-wide value, `frontend_url` falling back to
  the first configured origin. A tenant with both a web app and a mobile app could not
  serve both, because a link has to arrive in one or the other.

  `GET /magic-link` now takes an optional `redirectUri` query parameter. A supplied value
  is validated against the configured `origins`, exactly the way `resolveOAuthRedirectUri`
  already validates an OAuth redirect, and a value outside them answers `400`. The token is
  set as a `token` query parameter on the target, replacing one of that name the caller had
  already put there so the client is never handed two.

  **Additive.** Omit the parameter and the destination is unchanged, so no existing caller
  has to do anything.

  The redirect matching that OAuth had inline is now `src/lib/redirectAllowlist.ts` and
  shared by both flows, so an auth server has one place where "may we send someone here"
  is decided rather than one per flow.

  The allowlist is the WebAuthn `origins` list because there is no dedicated one. A
  destination that cannot be expressed as one of those, a custom scheme like `myapp://` or
  a universal link on a host that is not a WebAuthn origin, needs a
  `magic_link_redirect_uris` system config key. That key would live in
  `@seamless-auth/types` and needs a coordinated release, so it is deliberately left as a
  follow-up rather than bundled here.

- e47f16f: Stop the login request body downgrading a passkey-only policy.

  `POST /login` accepts a `passkeyAvailable` hint so a client without WebAuthn
  support is offered something it can actually complete. That hint was folded into
  the decision about whether passkey was usable at all, and the passkey-only branch
  was gated on the result. So a caller sending `passkeyAvailable: false` skipped
  that branch and was offered `magic_link`, `email_otp` and `phone_otp` instead,
  which turned off `passkey_login_fallback_enabled: false` from the request body.
  The one setting whose job is to keep a passkey-holding account on passkeys could
  be switched off by the account's own client.

  The hint is now advisory, which is all a self-reported capability can safely be.
  It can remove passkey from a set the policy already permits, and it cannot add a
  weaker method to a passkey-only one.

  **Behaviour change.** With `passkey_login_fallback_enabled: false`, an account
  that holds a passkey is now offered passkey only, whatever the client reports. A
  browser that genuinely cannot run the ceremony cannot sign in to such an account,
  which is what passkey-only means: the previous behaviour offered email OTP to
  anyone who claimed not to support passkeys. Accounts with no passkey are
  unaffected and keep the configured methods.

  This also closes a quieter version of the same problem. The React SDK computes
  the hint asynchronously and starts from `false`, so a user submitting before that
  check resolves, or hitting the error path, sent `passkeyAvailable: false` from a
  perfectly capable browser and was silently dropped to a weaker method.

- 606b1a4: Advertise every credential algorithm the FIDO specification requires.

  Registration relied on the SimpleWebAuthn default of `[-8, -7, -257]`, which
  omits `RS1`. FIDO Server Requirements v2.3 requires a server to implement `RS1`,
  `RS256`, `ES256` and `EdDSA`, so a conformance run would have flagged it.

  The set is now stated explicitly and ordered by preference, with `RS1` last.
  `pubKeyCredParams` is an ordered preference list, and `RS1` is
  RSASSA-PKCS1-v1_5 with SHA-1: it is offered because the specification requires
  support for it, and placed last so that no authenticator with a better option
  available will choose it.

  Verification is pinned to the same set. It previously fell back to every
  algorithm the library knows, which meant accepting a credential using something
  this server never offered.

  Stating the set also means a library upgrade cannot quietly change what is
  advertised, which a test now pins.

### Patch Changes

- 7ee36cf: Scan, describe and sign the published container image.

  Adopters pulling `ghcr.io/fells-code/seamless-auth-api` had no way to verify what
  was inside a tag or that it came from this repository. The release workflow now:

  - Builds the image and scans it with Trivy **before** it is pushed, failing on
    fixable high or critical findings, and reports the findings to the security tab
  - Attaches an SPDX SBOM and a provenance attestation to the image, so the
    registry can answer what is inside a tag and where it was built
  - Signs the pushed digest with cosign, keyless, so there is no signing key to
    store or rotate
  - Prints the digest and the exact verification commands to the job summary

  Unfixed findings do not block, and neither do npm's own bundled dependencies
  inside the Node base image, which the container never invokes and which no change
  here can patch. Verified against `node:24-slim`: without that exclusion the gate
  fails on four findings in npm's own tree on the first release. The application's
  own dependencies are still scanned and still block, which is the part this
  repository controls. A gate that blocks on something nobody can fix only trains
  people to bypass it.

- 9e420c8: Drop the vestigial `users.challenge` and `users.challengeContext` columns.

  WebAuthn challenges moved to the `webauthn_challenges` table, which gave them a
  purpose, an expiry and one-time use. These two were left behind so that release
  could be rolled back without losing challenge state, and nothing has read or
  written either since. Left in place they read as live state to anyone opening
  `src/models/users.ts`.

  The `down` restores both nullable, which is the shape they had. It does not
  restore data and does not need to: a challenge lives 300 seconds, so anything a
  rollback could carry across has already expired, and the worst case is an
  in-flight ceremony that the user starts again.

- b3ceae2: Keep the package pre-1.0 until cutting 1.0 is a decision.

  Two changesets asked for a major bump, which would have released 1.0.0 as a side
  effect of landing a breaking change rather than because the code was judged ready
  for it. Both are now minor, which under 0.x already signals a break, and both keep
  the breaking-change warning in their body where it does the reader some good.

  A CI check fails the build on any major changeset, so the next breaking change
  cannot quietly reintroduce this. Delete that check in the same change that cuts
  1.0.

- 5efcf5c: Load the conformance metadata statements the FIDO tools actually ship, and let
  their attestation statements validate.

  Two defects in conformance mode, both found by the first real run of the FIDO2
  Conformance Test Tools:

  - **Statements were never loaded.** The tools' "DOWNLOAD SERVER METADATA" archive
    unzips to a nested `metadataStatements/` directory, and the loader only read
    JSON files at the top level of `FIDO_CONFORMANCE_METADATA_DIR`. It silently
    found none. With `requireKnownAuthenticator` set, the metadata service runs in
    strict mode, so every conformance authenticator was refused as unlisted and
    every registration failed. The loader now recurses, so the archive can be
    dropped in unedited as the documentation already promised.
  - **Vendor attestation roots blocked their own tests.** The tools sign Apple,
    Android Key and SafetyNet statements with their own test roots, so validating
    them against the real vendor roots could never succeed. Those preset roots are
    now cleared in conformance mode, which lets the library fall back to the roots
    carried in the metadata statement.

  - **Registration options advertised an extension nobody asked for.**
    `generateRegistrationOptions` always appends its own `credProps`, and the tools
    compare the echoed extensions to the requested set for exact equality, so a
    request for `{"example.extension.bool": true}` came back as that plus
    `credProps` and failed. The requested set is now echoed verbatim. The
    authentication options path never had the problem, since the library passes
    extensions through there unchanged.

  All three are confined to `FIDO_CONFORMANCE_MODE`, which is refused under a
  production `NODE_ENV`. No deployed behaviour changes.

- 5ccced6: Derive the default authenticator policy from the schema instead of restating it.

  `SYSTEM_CONFIG_DEFAULTS.authenticator_policy` listed each field by hand, so a
  field added to `AuthenticatorPolicySchema` upstream stayed absent here until
  somebody noticed. That is not hypothetical: it is how the default fell behind
  when the schema gained `attestation` and `requireKnownAuthenticator`, and again
  when it gained `syncedPasskeys`, `aaguidAllowList` and `aaguidDenyList`.

  Parsing the schema with no input yields exactly the same object it produced by
  hand, so nothing changes today. What changes is that the next field arrives with
  the default the schema gives it rather than silently missing, and a test now
  fails if the two ever disagree.

- d0514db: Stop untrusted values reaching the log and the audit trail intact.

  Log messages interpolate request paths, provider ids and similar caller-supplied
  values through template strings across the codebase. A newline in one of those
  let a caller forge a second log entry. Control characters are now escaped
  centrally in the logger format, the single place every line already passes
  through for redaction, rather than at each call site where one missed
  interpolation reopens it.

  `redactSensitiveValue` built its output on a plain object, so a `__proto__` key
  in audit metadata hit the prototype setter instead of creating a property: the
  key vanished from the redacted output unredacted, and replaced that object's
  prototype with caller-supplied content. The output is now built on a null
  prototype, so the key is recorded as ordinary data.

  Dev signing key generation checked for a key file and then wrote one, so two
  processes starting together could both generate and both write, leaving one
  signing with a key that was neither on disk nor published in JWKS. Both paths
  now create the file exclusively and adopt the winner's key on losing the race.

  The slug trim matches a single leading or trailing dash rather than a run. The
  preceding collapse leaves no two dashes adjacent, so a run cannot occur, and
  matching one made the trim backtrack over an input of many dashes for a
  repetition that was never there.

- 682de10: Stop the test suite failing on assertions unrelated to the change under test.

  `vi.clearAllMocks()` in each spec's `beforeEach` empties call history but leaves
  the `mockResolvedValueOnce` queue intact, so a value queued by one test and never
  consumed was returned to a later, unrelated one. That shifted every subsequent
  queued value by a place, surfacing as a wrong status, a wrong body, or a request
  that never settled and timed out. Vitest now resets mocks between tests, which is
  what drains the queue.

  `vi.stubEnv` and `vi.stubGlobal` write to the process rather than the module
  registry, and `isolate` does not roll those back between files, so a stubbed
  `NODE_ENV` or a stubbed global `fetch` outlived the file that set it. Both are
  now restored automatically. `APP_ORIGINS` moved from a stub in `mocks.ts` to a
  plain assignment in `env.ts`, since restoring stubs before every test would
  otherwise drop it after the first test of each file.

  Route handlers answer the request before their fire-and-forget audit logging
  settles, so supertest resolved with continuations still queued and a stray call
  could land in the middle of the next test, breaking a `toHaveBeenCalledTimes` or
  a `toHaveBeenNthCalledWith` on a shared mock. Those are now drained after every
  test.

  With the leaks closed, spec files no longer have to run one at a time:
  `fileParallelism` is back on and the suite runs in about a sixth of the time.
  `npm run coverage` no longer forces sequential execution either.

- 52503b3: Resolve the high severity advisories in the dependency tree.

  `npm audit fix` cleared six high severity findings, all transitive, with no
  change to `package.json` and no change in behaviour. Two moderate advisories
  remain from `sequelize`, whose only offered fix is a downgrade to version 3.

## 0.7.4

### Patch Changes

- 7b8b6c2: Add `TRUST_PROXY` so the client address can be read from `X-Forwarded-For`.

  Express leaves `trust proxy` off by default, so behind a load balancer `req.ip` resolved to the
  balancer rather than the caller. Every client shared one bucket in the global rate limiter and the
  slow-down middleware, and `express-rate-limit` logged an `ERR_ERL_UNEXPECTED_X_FORWARDED_FOR`
  validation error on each request. Set `TRUST_PROXY` to the number of proxies in front of the server
  (`1` behind a single load balancer) to restore per-client limiting. It stays unset by default
  because a directly reachable server that trusts the header lets a client forge its own address.

## 0.7.3

### Patch Changes

- 9c379b0: Drop the orphaned bootstrap secret check from the container entrypoint.

  `validateEnvs.sh` still required `SEAMLESS_BOOTSTRAP_SECRET` whenever `SEAMLESS_BOOTSTRAP_ENABLED`
  was `true`. Both variables were removed with the admin bootstrap invite flow, so nothing in the
  runtime reads either one. A deployment that carried the old `SEAMLESS_BOOTSTRAP_ENABLED=true` over
  from a previous release refused to boot until it supplied a secret that no longer did anything.

## 0.7.2

### Patch Changes

- 892e616: Raise the default `refresh_token_ttl` from `1h` to `1d`.

  `refreshTtl` is the lifetime the server adapter gives the refresh cookie, so a one hour fallback
  capped the whole session at one hour no matter how active the user was. An app that holds state
  locally and makes no API calls for a couple of hours (a long form, for example) could not refresh
  afterwards, so the first save returned 401 and the work was lost. The session row itself already
  lives one day (`computeSessionTimes`), so the old fallback also under-reported the real refresh
  window.

  This changes runtime behavior for any deployment that relied on the fallback or on the shipped
  `1h` example value. Refresh tokens are rotated on use and stored hashed, so the longer lifetime is
  consistent with the existing session model. Set `REFRESH_TOKEN_TTL` (or the `refresh_token_ttl`
  system config row) to keep a shorter window.

  The bundled `.env.example` and compose files now ship `REFRESH_TOKEN_TTL=1d` to match.

## 0.7.1

### Patch Changes

- 381d87e: Send the registration response's `ttl` as a number.

  It was the string `'300'`, the only `ttl` this API sends that was not a number. A caller sets its
  registration cookie from it, and the Fastify adapter passes the value to a cookie library that
  requires an integer, so registration failed there with `TypeError: option maxAge is invalid: 300`.
  The Express adapter multiplies it into milliseconds, which coerces the string, so the same response
  worked and the mismatch went unnoticed.

  Requires `@seamless-auth/types` 0.6.0, where `RegistrationSuccessSchema.ttl` becomes a number.
  Response bodies are validated against that schema at runtime, so the two move together.

## 0.7.0

### Minor Changes

- 6bd56c4: Serve the publicly visible system configuration from an unauthenticated `GET /system-config/public`.

  It returns the configured `loginMethods` and nothing else. The bundled sign-in screens in the SDKs
  render before anyone has a session, so they cannot read the configuration and today fall back to a
  hardcoded list of methods. That list can advertise a method an instance has turned off. This lets a
  client ask instead.

  It also unblocks offering a skip on passkey registration, which is only safe when another login
  method is enabled. A client that cannot see the method list cannot make that call safely.

  The handler reads through `getLoginPolicy`, so a tainted or partially written config answers with
  the defaults rather than failing. A signed-out client with no methods has nothing to render, and a
  500 here would take the sign-in screen down with it.

  Every other key in the system configuration stays behind the admin routes.

## 0.6.0

### Minor Changes

- d248f4e: Make scoped admin roles assignable and discoverable.

  `POST /admin/users` and `PATCH /admin/users/:userId` now reject any role that is not in
  `available_roles` with `400 Invalid roles`, naming the offending roles in `details.roles`.
  Previously a typo like `admin:reed` was accepted and stored, granted nothing because enforcement
  never matches an unlisted role, and reported no error. The match is exact, so wildcards and deeper
  scopes must be listed to be handed out. An empty or unreadable role catalog skips the check rather
  than rejecting every assignment.

  `PATCH /admin/users/:userId` previously returned its `400` through a schema that stripped
  `details`, so the caller could not see what was rejected. Both user endpoints now use a validation
  error schema that carries it, and `POST /admin/users` declares its `400` and `409` responses in
  OpenAPI.

  The `OWNER_EMAIL` grant is now `admin:write` rather than a bare `admin`, stating the owner's
  authority in the scoped vocabulary. Instances whose `available_roles` lists only `admin` still get
  `admin`, which is equivalent in power, so the grant never becomes a no-op.

  `.env.example` now ships `admin:read` and `admin:write` in `AVAILABLE_ROLES` so the console's role
  picker offers read-only admin. `AVAILABLE_ROLES` seeds `available_roles` on first boot only, so
  existing instances need the scoped roles added through the admin system-config endpoints.

- 28d6c22: Support TLS to Postgres. `DB_SSL` (`true`/`false`, or an `sslmode` value such as `require` or
  `verify-full`) and an `sslmode` query parameter on the connection string now set Sequelize's
  `dialectOptions.ssl`, and `DB_SSL_CA` supplies a server CA bundle as inline PEM or a file path.
  Certificate verification follows libpq semantics: `require` encrypts without verifying, `verify-ca`
  and `verify-full` verify, and supplying a CA bundle turns verification on. `DB_SSL_REJECT_UNAUTHORIZED`
  overrides it either way. TLS stays off by default.

  `DB_URI` is now accepted as an alias for `DATABASE_URL`. Connection and TLS resolution is shared
  between the running app and the startup migrations, so a connection string configured without the
  discrete `DB_*` variables no longer breaks migrations.

- 7932ec7: Adopt `@seamless-auth/types@0.4.0` as the source for the shared contract. 88 schema definitions
  across 30 files become re-exports, removing roughly 900 lines of definitions this repo maintained
  in parallel with the SDKs, the dashboard, and the CLI. `roleGrantsAccess`, `hasScopedRole`, and
  `ROLE_NAME_PATTERN` now come from the package too, and the local transport widening shim added
  alongside the passkey fix is gone since the shared `TransportSchema` carries the full WebAuthn set.

  Two response shapes change as a result:
  - Organization and membership `createdAt`/`updatedAt` were `z.any()` and are now typed ISO
    date-times and required. They were always sent; they are now documented accurately.
  - `magic_link_email` delivery marks `token` optional, and anomaly events mark `type` optional,
    matching the shared schemas. Both are still always present in responses.

  Several schemas stay local because the shared versions would lose behavior: the pruned auth event
  list and the query filter built on it, the interval-aware metrics window cap, the timeseries
  `total`/`categories` fields, the grouped-summary `outcomes`, the OTP and magic-link success
  envelope that carries `token` and `delivery`, PRF salt validation, role assignment validation, and
  the JWKS and health responses that no other repo consumes. Each is commented with why.

- 5ecd1f2: Give `POST /login` a single rejection shape and record the server's security posture.

  Every `/login` failure now answers an identical `401 { "error": "Not Allowed" }`. An unknown
  identifier, an unverified account, an account with no permitted continuation method, and a failure
  to mint the pre-auth token previously produced three distinguishable bodies, so an unauthenticated
  caller could tell which case it had hit. The reason is still recorded in the `login_failed` auth
  event metadata, so operators keep the detail.

  The two identifier-lookup failure branches, which fire when the database is unreachable rather
  than when the identifier is unknown, answered `401` on the email path and `403` on the phone path.
  Both now answer `500 { "error": "Server error" }`, so an outage is reported as an outage instead
  of as a failed login.

  `loginMethods` is unchanged on the success response. Removing it buys no enumeration benefit until
  unknown identifiers also receive a decoy token, and dropping it early would degrade legitimate
  clients to a default method list.

  New `docs/security-posture.md` states the deliberate tradeoffs and their mitigating controls: the
  residual enumeration on `/login` and what closing it would take, ephemeral token replay within its
  5 minute TTL, email and phone being plaintext at rest, and the per-deployment `aud` scheme.

- 8ebdc2e: Standardize the error response shape. Every `4xx` and `5xx` response now carries a required
  `error` string, with `message` reserved for optional extra detail, so a consumer reads one field
  to learn why a call failed.

  25 handlers across the WebAuthn, user, internal metrics, dashboard, and security endpoints
  returned `{ message }` with no `error`. They now set `error`. Eight error responses on the
  `/internal/*` routes were declared with `MessageSchema`, which has no `error` field and would have
  stripped it; they now use `ErrorSchema`.

  `InternalErrorSchema` was a byte-identical duplicate of `ErrorSchema` and is now a deprecated alias
  of it. Nothing changes on the wire for the 53 routes that reference it.

  Success responses are untouched: `{ "message": "Success" }` on a `200` is a success payload, not an
  error body.

  A new conformance test walks every registered route and fails if a failure response declares a
  schema without a required `error` string, so a new route cannot reintroduce the split.

- ecaee6b: Prune auth event types that nothing emits, and fix the consumers that searched for them.

  15 of the 74 declared types had no emit site anywhere in `src/`. Five of them were actively
  queried by the security anomaly detector (`bearer_token_failed`, `jwks_failed`, `otp_failed`,
  `recovery_otp_failed`, `user_data_failed`), so those failure categories always returned nothing,
  while `verify_otp_failed`, `totp_failed`, `magic_link_failed`, and `logout_failed` were emitted and
  never searched for. The admin event filter had the same problem: `otp` expanded to a type nothing
  emits and missed every `verify_otp_*` and `mfa_otp_*` event, and `suspicious` named two types that
  are never written.

  Removed: the `bearer_token_*` and `jwks_*` families, `recovery_otp_*`, `user_data_failed`,
  `user_data_success`, `otp_failed`, `mfa_otp_suspicious`, `service_token_suspicious`, and
  `webauthn_login_suspicious`.

  The failure and suspicious groupings are now derived from `AUTH_EVENT_TYPES` instead of being
  hand-copied, so adding an event type files it in the right bucket automatically. A test asserts
  every declared type has an emit site, which is what would have caught the removed `bootstrap_admin_*`
  entries when that feature went away.

  Reading historical rows is unaffected: stored events are returned as `z.string()` and the query
  filter accepts any string, so events recorded under a removed name still appear.

- f7f95dc: Broaden the internal metrics endpoints beyond login success and failure.

  Auth event types are now rolled up into mutually exclusive categories (`suspicious`, `login`,
  `registration`, `webauthn`, `oauth`, `magicLink`, `otp`, `totp`, `stepUp`, `token`, `system`,
  `other`). Previously the grouping matched on substrings in order, so `webauthn_login_success` and
  `oauth_login_success` were counted as plain logins and never appeared in their own buckets.
  - `/internal/auth-events/timeseries` buckets now carry `total` and a `categories` map.
    `success` and `failed` stay login-only, so existing dashboards keep working.
  - `/internal/auth-events/grouped` returns the new categories in `summary` plus an `outcomes`
    roll-up, counts in the database instead of loading every auth event into memory, and accepts
    `from`, `to`, and `userId`.
  - `/internal/auth-events/login-stats` and `/internal/auth-events/summary` accept the same
    `from`, `to`, and `userId` filters as the other metrics endpoints.

  Two date-window fixes: the timeseries used to validate `from`/`to` and then return a now-relative
  window anyway (and with `interval=day` it queried only the last 24 hours while filling 30 daily
  buckets). Buckets now span the requested window. The maximum window is also capped per interval,
  31 days for `hour` and 366 days for `day`, and an open-ended window is measured against the
  current time rather than being unbounded.

- ddf9b41: Generate a real typed client from OpenAPI. `src/generated/api.ts` was an empty
  openapi-typescript stub (`paths = Record<string, never>`) with no way to regenerate it. It now
  carries the full contract, generated from the live route definitions along with a committed
  `openapi.json`.

  `npm run generate:api` produces both. It loads the route modules into a throwaway Express app to
  populate the OpenAPI registry, so no server, environment, or database is needed, and it refuses to
  write an empty spec. Output is prettier-formatted so regenerating never leaves the tree failing
  `format:check`.

  Both artifacts are covered by a test that rebuilds the document and compares it to what is
  committed, so a route or schema change that is not regenerated fails CI instead of silently
  drifting. The comparison ignores `info.version`, which tracks `package.json` and is bumped by
  Changesets on release.

- b3cb4d3: Add a one-command local stack. `docker compose up` now brings up Postgres and the published API
  image together with development defaults, so trying the project no longer means setting up
  Postgres, writing a `.env`, and generating secrets by hand. Migrations run on first boot, a
  development signing keypair is generated, and the admin console is served at
  `http://localhost:5312/console`. `OWNER_EMAIL` defaults to `owner@example.com`, so signing up with
  that address gives a working admin.

  The previous source-built stack moved to `docker-compose.dev.yml` for contributors. It no longer
  requires a `.env` file (one is used when present, and its values win) and it no longer depends on
  a prior `npm run build`, which meant it could not start from a fresh clone. A new `dev:container`
  script runs the watcher without `--env-file`.

  Neither compose file pins `container_name` any more, so a leftover container from an older stack
  no longer blocks startup.

- 81d8ea5: Ship admin dashboard v0.4.0 in the API image.

  `SEAMLESS_ADMIN_DASHBOARD_REF` moves from v0.3.0 to v0.4.0, so the SPA served at `/console` picks
  up that release. It brings keyboard and screen-reader operability across the app shell and charts,
  a step-up path for admins with no passkey, editable organization memberships, inline validation and
  unsaved-changes warnings in system configuration, refresh and export on monitoring, and fixes to
  the user directory, the events view, and sign-in failure messaging.

  The ref is a release tag rather than a floating branch, so the dashboard only changes when this
  value does.

- e9c10b1: Remove the admin bootstrap invite flow. `POST /internal/bootstrap/admin-invite` is gone, along with
  the `bootstrapToken` field on `POST /registration/register`, the `bootstrap_invite_email` external
  delivery kind, the `bootstrap_admin_granted` and `bootstrap_admin_check_skipped` auth event types,
  and the `SEAMLESS_BOOTSTRAP_ENABLED`, `SEAMLESS_BOOTSTRAP_SECRET`, and `SEAMLESS_AUTH_DEBUG_SECRETS`
  environment variables. A migration drops the `bootstrap_invites` table.

  The first admin is now granted through `OWNER_EMAIL`: a user who signs up with a configured owner
  email receives the admin role on account creation.

### Patch Changes

- 81d8ea5: Prune unused dependencies and clear the fixable audit findings.

  Removed three declared dependencies that nothing in the repo imports: `@sequelize/postgres`
  (an alpha of the Sequelize v7 rewrite, which sat in `dependencies` next to `sequelize@6` and
  shipped to the runtime image), `@types/bcrypt` (the code uses `bcrypt-ts`, which carries its own
  types, and a types package does not belong in production dependencies), and `ts-node` (everything
  runs through `tsx`). The production dependency tree drops by 38 packages.

  `tsx` moves to `^4.23.1`, which takes `esbuild ~0.28.0` and so resolves the patched `esbuild`
  0.28.1, and the `allowScripts` pin follows it. Together with `npm audit fix`, this clears the
  `esbuild`, `fast-uri`, `js-yaml`, `tar`, and nested `minimatch` advisories.

  `@types/node` moves to `^24.10.1` to match the `>=24 <25` engine and the pinned Node 24 runtime,
  and `@eslint/js` moves to `^10.0.1` to line up with the already-installed ESLint 10. The ESLint 10
  recommended set adds `preserve-caught-error`, which the log-and-rethrow sites in `src/lib/token.ts`
  and `src/utils/otp.ts` already satisfy, so enabling it needs no further source changes.

  Two advisories are knowingly left in place because neither has a non-breaking fix. `sequelize-cli`
  6.6.5 (the latest) still depends on `js-beautify`, which reaches a vulnerable `brace-expansion`;
  pinning `brace-expansion` to the patched 5.0.8 is not viable because its CJS entry exports
  `{ expand }` while the `minimatch@9` in that chain calls the default export, which would break
  migrations at container start. `sequelize@6` pins `uuid ^8`, and the `uuid` advisory covers only
  `v3`/`v5`/`v6` with a `buf` argument while Sequelize uses `v1` and `v4`, so it is not reachable.

- 870c370: Stop truncating passkey transports. A cross-device passkey reports `hybrid`, older Chrome reported
  `cable`, and security keys can report `smart-card`, but the credential serializer filtered
  `transports` down to the pre-hybrid `usb`/`ble`/`nfc`/`internal` set before building the response.
  Those credentials reported an empty transport list to every client, including `/users/me` and the
  admin user detail view.

  Stored data was never affected: the column is unconstrained JSON and registration writes the value
  through verbatim, so the correct transports come back as soon as the read path stops dropping them.
  No migration or backfill is needed.

  `CredentialResponseSchema` carries a local override widening `transports` to the full WebAuthn set,
  because `@seamless-auth/types@0.1.3` still declares the narrow one. The override and
  `src/lib/authenticatorTransports.ts` can both be deleted once the widened types release is adopted.

## 0.5.0

### Minor Changes

- 96e8797: Auto-grant the admin role to a user who signs up with an `OWNER_EMAIL` address.
  Managed instances are provisioned with `OWNER_EMAIL` (the tenant owner, optionally
  a comma separated list); when that user first registers (email/OTP) or signs in
  through a verified OAuth profile, they receive the `admin` role in addition to the
  default roles, provided `admin` is an available role. This makes the bundled
  `/console` admin dashboard usable on a freshly provisioned instance without a
  separate bootstrap-promotion step. The grant is a no-op when `OWNER_EMAIL` is
  unset, so non-managed deployments are unchanged, and it only ever applies to an
  email whose control the signup flow has already verified.

## 0.4.0

### Minor Changes

- 7ea0a9d: Add a `DISABLE_AUTH_RATE_LIMITS` testing escape hatch.

  Beyond the configurable global limiter (`RATE_LIMIT`), dedicated per-IP and
  per-identity limiters guard the OTP, magic-link, registration, and OAuth routes,
  plus JWKS. An automated test or conformance suite driving many of these flows from
  a single IP trips them. Setting `DISABLE_AUTH_RATE_LIMITS=true` now makes every
  auth limiter skip. It is refused under `NODE_ENV=production` (like
  `ALLOW_UNCREDENTIALED_DELIVERY_SECRETS`), so it can never weaken a deployed server.
  Defaults to off.

- 47282ee: Surface actionable OAuth callback failure codes.

  The OAuth callback previously collapsed every profile failure into a generic
  `400 { error: 'OAuth login failed' }`, so a user whose provider returned no email
  (the most common case, for example a GitHub account with no public email) had no
  way to know what to fix. The callback now returns a stable machine-readable `code`
  alongside the existing `error` string for the curated, user-actionable cases:
  `oauth_missing_email`, `oauth_email_not_verified`, and `oauth_missing_subject`.
  Unexpected internal failures still return the generic message with no detail, and
  the audit event records the specific reason instead of the blanket
  `callback_failed` for the known cases.

- 8c218c4: Make admin system-config writes authoritative so they survive a restart.

  Env-mapped `system_config` rows are re-seeded from their environment variable on
  every boot for any row whose `updatedBy` is `NULL`. Admin console writes went
  through the access-token path, which never populated `updatedBy` (only the
  service-token path did), so a change made in the console (for example adding an
  OAuth provider or enabling the `oauth` login method) was silently reverted on the
  next restart, contradicting the documented contract.

  The whole-config `PATCH /system-config/admin` and the per-provider
  `/system-config/oauth-providers` endpoints now record the acting admin's id in
  `updatedBy` on the access-token path, in addition to the existing service-token
  path, so an admin change is genuinely authoritative and is no longer overwritten
  from env. Boot now also logs a warning when it overwrites a stored value that
  differs from the env-derived one, so the reseed is no longer silent.
  `docs/configuration.md` is updated to describe the real precedence.

## 0.3.0

### Minor Changes

- fe78de9: Add admin routes to manage OAuth providers at runtime without hand-editing `system_config` or replacing the whole config array. New endpoints under the existing SystemConfig admin surface: `GET /system-config/oauth-providers` (list), `POST /system-config/oauth-providers` (add, 409 on duplicate id), `PATCH /system-config/oauth-providers/:id` (update, 404 on unknown id), and `DELETE /system-config/oauth-providers/:id` (remove, 404 on unknown id). Each route requires an admin access token (`requireAdmin('read')` for the list, `requireAdmin('write')` for mutations), validates against `OAuthProviderConfigSchema`, invalidates the system-config cache after writes, and records a `system_config_updated` audit event. Client secrets stay out of the API surface: providers continue to reference `clientSecretEnv` and the routes never accept or return a raw secret. Providers remain editable through the existing `PATCH /system-config/admin` whole-array patch, so this is additive.
- 916a3b7: Require a validated internal service token for external delivery in all environments. `canReturnExternalDelivery` no longer treats a non-production `NODE_ENV` as sufficient, so the `x-seamless-auth-delivery-mode: external` header must now be accompanied by an `x-seamless-service-token` that passes issuer, audience, and subject validation. `canReturnSensitiveDevelopmentDetails` is gated the same way. Local development that cannot present a service token can set `ALLOW_UNCREDENTIALED_DELIVERY_SECRETS=true`, an explicit opt-in that is ignored when `NODE_ENV=production`.
- 0005244: Serve the admin dashboard SPA at the `/console` subpath on the API's own origin. Static serving is additive and gated behind `SERVE_ADMIN_DASHBOARD` (enabled by default): the admin API routes are registered first and keep priority, and an SPA history fallback returns the dashboard `index.html` for unmatched `/console` and `/console/*` navigations, with correct MIME types, long-lived immutable caching for hashed assets, and `no-store` on the shell. `/console` is used instead of `/admin` so the SPA namespace never overlaps the admin API under `/admin/*`. The Docker image builds the dashboard from a pinned git ref (the `SEAMLESS_ADMIN_DASHBOARD_REF` build ARG) with base path `/console` and copies it into the runtime image. No CORS changes are needed because the dashboard is same-origin.

### Patch Changes

- 594df9b: Fix response schema handling so a controller response that fails its declared schema is no longer overwritten. Previously the API replaced the real body with a generic `Response validation failed` object and leaked internal Zod issues to clients. It now logs the drift server-side and returns the controller's intended response unchanged.
- ff8067d: Bind the `aud` claim on signed user tokens. `signAccessToken`, `signRefreshToken`, and `signEphemeralToken` now call `.setAudience(ISSUER)` in addition to `.setIssuer(ISSUER)`. The Seamless adapter verifies signed auth responses with `aud === audience`, and the deployment contract requires the adopter's `audience` to equal its `authServerUrl`, which is byte-identical to this server's `ISSUER`. Without the claim, jose rejects every token the adapter checks, so login, registration, OAuth, OTP, magic-link, and organization-switch all fail once the adapter's audience binding ships. The claim is additive and ignored by verifiers that do not check it.

## 0.2.7

### Patch Changes

- 7b33abc: Fix OAuth signup writing a synthetic `oauth:<provider>:<subject>` string into the user's phone field. New OAuth users now have a null phone since the provider supplies no phone number.

## 0.2.6

### Patch Changes

- 3cbc491: Build and run the Docker image on Node 24 (`node:24-slim`) to match the
  package's `engines.node` (`>=24 <25`). The image previously used `node:20-slim`,
  which triggered EBADENGINE warnings and could crash the container at startup,
  including in the CLI conformance harness.

## 0.2.5

### Patch Changes

- c71d182: Parse the `FRONTEND_URL` env var as a single string in `parseSystemConfigEnvValue`.
  The `frontend_url` system config was added to the env map and schema but never
  handled by the env parser, so bootstrap threw `Unhandled system config key:
frontend_url` whenever `FRONTEND_URL` was set. Document the variable in
  `.env.example`.

## 0.2.4

### Patch Changes

- f2e3faa: Build the magic-link redirect from a dedicated frontend URL. Add an optional
  `frontend_url` system config (env `FRONTEND_URL`) and use it as the base for
  emailed magic links, falling back to `origins[0]` when unset. Previously the
  link was always built from the first configured origin, which could point at a
  non-frontend origin (for example an API host) depending on origin ordering.

## 0.2.3

### Patch Changes

- 0201af6: Mark `GET /logout` as deprecated in the generated OpenAPI document.

  `defineRoute` now supports a `deprecated` flag that is forwarded to the OpenAPI
  operation. The legacy `GET /logout` route sets it, so consumers and generated
  clients can detect the deprecation and migrate to `DELETE /logout/all`. Runtime
  behavior is unchanged.

- 7d89315: Remove the legacy refresh-token fallback scan.

  Refresh-token lookup now resolves sessions solely by their indexed `refreshTokenLookup`
  fingerprint. The compatibility path that scanned all pre-fingerprint sessions and
  bcrypt-compared each hash on a lookup miss has been removed, along with its per-request
  `Session.findAll` scan. Sessions created before the `refreshTokenLookup` migration are no
  longer refreshable and must re-authenticate; such sessions are long past the refresh-token
  TTL, so no active sessions are affected.

- a236888: Rate limit the `POST /registration/register` endpoint.

  Registration now applies the same per-IP and per-identity limiters already used by
  the OTP and phone-registration routes. This closes an unthrottled path that allowed
  registration/OTP spam and account enumeration against the endpoint.

- ac309bb: Validate `system_config` on the runtime read path.

  `getSystemConfig()` now parses stored configuration against `SystemConfigSchema` on load
  instead of trusting the database rows with a cast. Invalid configuration fails loudly (the
  call throws and the error is logged) rather than flowing malformed values into auth logic.
  Also corrects the cache TTL comment (the value is 5 minutes, not 30 seconds).

## 0.2.2

### Patch Changes

- 03651ba: Harden and regression-test the magic link and OTP sign-in flows.
  - Magic link: polling while waiting now returns `204` (no body) instead of `500`,
    fixing the broken starter sign-in; removed dead device-binding code from verify
    (binding is enforced at the poll step); the post-session write is awaited.
  - OTP: the verify endpoints are now rate-limited; OTPs are stored and compared
    hashed-only (the transitional plaintext fallback is removed); post-session writes
    are awaited.
  - CI: formatting is enforced (`prettier --check`) and coverage thresholds are
    ratcheted so these flows cannot silently regress.

- 3292605: Env-mapped system config (e.g. `LOGIN_METHODS`) now takes effect over
  migration-seeded defaults. Previously the login-policy migration hard-seeded
  `login_methods` and `bootstrapSystemConfig` only seeded missing rows, so the env
  var was permanently ignored. Now bootstrap re-applies env values over config that
  was never changed through the admin API (`updatedBy IS NULL`), admin edits record
  `updatedBy` so they are preserved, and a migration re-applies env to existing
  un-edited rows.
- 6b6f1e6: Apply OAuthProviderConfigSchema defaults to providers configured via OAUTH_PROVIDERS. The
  env value was parsed with a raw JSON.parse, so per-provider fields like subjectJsonPath and
  emailJsonPath stayed undefined and OAuth profile extraction failed with a generic
  "OAuth login failed". The OAuth callback now also logs the underlying error. Fixes #49.

## 0.2.1

### Patch Changes

- 95d321f: Fixed an issue with passing non-valid tokens through to the auth server

## 0.2.0

- Current release baseline before Changesets-managed releases.
