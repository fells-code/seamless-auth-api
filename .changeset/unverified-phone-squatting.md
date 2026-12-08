---
'seamless-auth-api': minor
---

Phone numbers are now unique only once verified, and `POST /registration/phone` no longer answers 409.

Before, a unique constraint covered every row. Registering a stranger's number on an account, without proving it, kept the number's owner from ever adding it. The 409 from `POST /registration/phone` also told any signed-in caller whether a number was registered. Now:

- A migration replaces the `users_phone_key` unique constraint with a unique index on `phone` where `phone_verified` is true. Any number of unverified accounts may hold the same number. Verifying it claims it.
- `POST /registration/register` drops a supplied phone only when another account has verified it.
- **Breaking:** `POST /registration/phone` sends a code whether or not another account holds the number, and no longer answers 409.
- `POST /registration/phone` is now also limited per destination number, at four times `flow_rate_limits.otp.perIdentity` per window. Without the 409, that limit is what bounds how many codes other accounts can send to one number.
- User import treats a number as taken only when another account has verified it.
- `PATCH /admin/users/{userId}` answers 409 instead of 500 when another account already holds the email or has verified the phone.
- **Breaking:** `POST /registration/phone/verify` and `POST /otp/verify-phone-otp` answer 409 (`Phone number in use`) when another account has already verified the number. That is the only point where it shows, and only to someone who has just proven they hold the phone.

The down migration restores the full unique constraint and fails if two accounts hold the same number.
