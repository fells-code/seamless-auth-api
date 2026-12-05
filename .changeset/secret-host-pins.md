---
'seamless-auth-api': patch
---

Secrets named by configuration can now be pinned to the hosts they may be sent to. Set `<NAME>_HOSTS` (for example `GOOGLE_CLIENT_SECRET_HOSTS=oauth2.googleapis.com`) and an OAuth provider whose token endpoint, or an OTLP audit sink whose endpoint, is not among those hosts is refused, when written where the endpoint is known and always before each token exchange or send. Pinning is recommended in production. An unpinned secret is still sent, and production logs a warning naming its variable once.
