---
'seamless-auth-api': patch
---

Magic links to a native-app target in `magic_link_redirect_uris`, such as `myapp://auth`, are now delivered by direct messaging. The API passes the app schemes from that list to `@seamless-auth/messaging`, which only sends `http:` and `https:` links otherwise; before, these links were accepted and then failed to send. An entry whose scheme a browser or mail client handles itself, such as `javascript:` or `data:`, is left out with a warning, and links to it are not sent.
