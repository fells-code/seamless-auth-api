---
'seamless-auth-api': patch
---

Callouts and OAuth provider requests each open a connection of their own instead of sharing Node's keep-alive pool, so the connect-time checks for `CALLOUT_PRIVATE_HOSTS` and `OAUTH_PROVIDER_PRIVATE_HOSTS` always run for the request they guard. A callout host is now compared with the `ISSUER` host without case or a trailing dot, and a callout to a private or loopback address and port the `ISSUER` host resolves to is refused as pointing at the API itself. The version on `/health/version` and the adapter manifest stays public; `docs/security-posture.md` records why.
