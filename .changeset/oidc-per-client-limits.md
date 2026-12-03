---
'seamless-auth-api': patch
---

The `/oidc/*` provider routes now rate limit each end client on its own, ahead of the existing shared ceilings. Payload writes, signatures and events are counted per client address, which the OpenID Provider service already forwards in `x-seamless-client-ip` and the API honours only alongside that service's token. One client may use a fifth of each shared ceiling (1200 payload writes per model, 600 signatures and 600 events a minute), and IPv6 clients are counted by /56. Calls that carry no client address, such as those from an older provider service, keep the shared ceilings alone, so no provider upgrade is required.
