---
'seamless-auth-api': patch
---

Removing a passkey with `DELETE /users/credentials` now signs out every other session on the account. The session that made the request is kept, since it has just passed a step-up. A passkey is usually removed because its device is lost or no longer trusted, and a session signed in from that device used to stay valid until it expired. The `credentials_deleted` audit event records how many sessions were ended, and each one is revoked with the reason `credential_deleted`. Access tokens a server adapter verifies locally still last until they expire.
