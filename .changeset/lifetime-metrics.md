---
'seamless-auth-api': minor
---

Adds `GET /internal/metrics/lifetime` (admin read) for lifetime totals: users created, sign-in successes and failures, success rate, OTP codes sent, passkey sign-ins, and every audit event recorded. A new migration adds the `lifetime_totals` table, which database triggers move forward on every insert into `auth_events` and `users`, so audit retention and deleted users do not lower the figures. The application role needs no write access to it, and any direct write, delete or truncate is refused. Totals start from the rows present when the migration runs, and `countedSince` reports the earliest row covered, so a deployment that pruned events before upgrading is not told it is seeing all time.
