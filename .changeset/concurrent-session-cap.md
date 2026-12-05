---
'seamless-auth-api': patch
---

The concurrent session limit (`max_concurrent_sessions`) now evicts the sign-in that started first, rather than the session row created first. A refresh writes a new row, so a session that refreshed often used to look newest and was never the one evicted. Eviction is now conditional on the row still being the head of its chain, and follows a refresh that rotated it so the replacement is evicted instead. Counting, evicting and creating a session now hold a per-user lock, so parallel sign-ins can no longer each count the same sessions and leave the user above the limit. A refresh that has inserted its replacement but not yet claimed it counts as one sign-in. With no limit configured, nothing is locked.
