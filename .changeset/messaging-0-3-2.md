---
'seamless-auth-api': patch
---

Depend on `@seamless-auth/messaging`, `@seamless-auth/messaging-aws` and `@seamless-auth/messaging-twilio` `^0.3.2`. Direct email delivery now HTML-escapes the app name, code and link in the built-in templates and checks its inputs more strictly: the app name must be a single line, sender and recipient addresses must be a single well-formed address (bare or `Name <address>`), and sign-in and magic links must be `http:` or `https:`. A deployment whose app name or sender address breaks these rules will see sends refused until the value is corrected.
