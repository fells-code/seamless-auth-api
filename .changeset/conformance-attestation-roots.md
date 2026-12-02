---
'seamless-auth-api': patch
---

Conformance mode no longer empties the Apple, Android Key and SafetyNet attestation roots. It installs the attestation roots carried by the loaded conformance statements instead, and keeps the vendor roots when none are loaded. An empty root list made Apple and SafetyNet skip certificate path validation, and `@simplewebauthn/server` 14.1.0 now refuses Android Key attestations outright when it is empty. Production deployments are unaffected: this code runs only in conformance mode.
