---
'seamless-auth-api': patch
---

Tightens three sign-in flows.

- `POST /webauthn/login/start` and `POST /webauthn/login/finish` are now rate limited per attempt (10 per window) and per address (ten times `flow_rate_limits.otp.perIp`, 100 by default). `GET /magic-link/check` is limited per attempt (300 per window, enough to poll every few seconds for the whole life of a link). These use the `flow_rate_limits` window. Before, only the global limiter applied. No cap spans an account's attempts: a pre-auth token comes from an address alone, so a stranger could spend that cap to block the owner.
- A passkey sign-in start that matches no credential on the account is now recorded as `webauthn_login_failed` instead of `login_failed`, so it no longer counts toward account lockout. Anyone holding a pre-auth token for an address could otherwise lock its owner out by asking for a credential id the account does not have.
- Issuing a WebAuthn challenge now deletes the user's spent and expired challenge rows. Before, every ceremony start left a row behind permanently.
- OAuth sign-in now refuses an account whose `revoked` flag is set, answering 403 `login_method_disabled`, before claiming or linking it. It was the one sign-in route that did not check the flag.
