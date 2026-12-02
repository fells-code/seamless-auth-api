---
'seamless-auth-api': patch
---

Webhook and audit sink delivery no longer query the database every second on every instance when nothing is configured to deliver to. Since 0.23.0 both loops ran once a second regardless, which kept pooled connections open and a serverless Postgres (Aurora Serverless v2, Neon and similar) from scaling down. Each loop now polls once a second while a webhook endpoint exists or an audit sink is enabled, and every 30 seconds otherwise, with a single read. Creating an endpoint or creating or enabling a sink wakes the loop on that instance at once; other instances pick it up within 30 seconds. Creating the first webhook endpoint starts delivery at the newest event, as before, so no history is replayed.
