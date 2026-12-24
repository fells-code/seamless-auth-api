---
'seamless-auth-api': minor
---

`GET /admin/users` and `GET /admin/sessions` filter and sort across every row. Users filter by role, verification, live session, and last sign-in (`signedInSince`, `notSignedInSince`, `neverSignedIn`). Sessions gain `search`, `usedSince`, `notUsedSince` and `expiresBefore`. Both take `sort` and `order`, and answer with `appliedFilters`, the parameters that shaped the result. Both lists now have a stable order, so a row no longer repeats or goes missing between pages, and `%` and `_` in a user search match literally.
