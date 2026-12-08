---
'seamless-auth-api': minor
---

One-time codes are now stored per sign-in or registration attempt instead of in a single slot on the user.

Before, every email and phone code for an account lived in one pair of columns on `users`. Starting a flow for an address replaced the code the owner was waiting on, and a recovery resume wrote its code over the open request's. Now:

- A new `one_time_codes` table holds each code hashed, keyed by user, channel and the attempt that asked for it (the ephemeral token's attempt, or the access session). Sending again for the same attempt replaces only that attempt's code.
- **Breaking:** a code verifies only on the attempt that requested it. A client that starts a new attempt (a second `POST /login`, for example) must send a new code on that attempt rather than submit one sent to the earlier one.
- A code also verifies only while the account still holds the address it was sent to.
- Spending a code and applying the verification happen under a lock on the user row, so a verification and an account claim racing each other can no longer act on a stale copy of the account. Magic link and OAuth claims take the same lock.
- Claiming an unverified account (by email code, magic link or OAuth) drops the codes other attempts requested before the address was proven.
- Account recovery always opens its own `awaiting_code` request. A resume records the request it resumes (`resumesRequestId`) and no longer replaces the owner's code on it.

The migration adds the table and the column. The old code columns on `users` stay in place and are no longer read, so an instance on the previous release keeps working during a rolling deploy. A code sent by the previous release does not verify on this one; it expires within five minutes and a new one can be sent. A recovery resume started on this release but verified on an instance still running the previous one opens a new recovery request instead of resuming, which only restarts the delay.
