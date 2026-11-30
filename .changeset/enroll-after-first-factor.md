---
'seamless-auth-api': patch
---

A user who adds their first passkey or authenticator app can add recovery codes, a phone or another factor in the same sign-in again. Since 0.24.0 the new factor made those routes ask for a step-up that only a factor from before the sign-in can pass, so a new user was stopped between their first passkey and their recovery codes until they signed in again. Only a factor enrolled before the session signed in now makes enrollment ask for a step-up. A factor added during the session is treated like no factor, which needs a sign-in from the last five minutes.
