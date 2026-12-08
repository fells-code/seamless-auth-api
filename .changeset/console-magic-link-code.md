---
'seamless-auth-api': patch
---

The admin console served at `/console` is now dashboard v0.15.0. Since 0.24.0 this API holds every magic link until it is confirmed with the code from the link's fragment, and the v0.14.0 console confirmed with the token alone: a link opened on the device that asked for it showed the other-device prompt, and approving it failed with `400`. v0.15.0 reads the code, confirms at once on the same device, and sends the code with an other-device approval. It also shows the lifetime totals from `GET /internal/metrics/lifetime` on the overview.
