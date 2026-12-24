# Changelog

## 0.2.0

### Added

- TTCP account provisioning with a separate confidential service client, opaque 15-minute tokens, strict admin/user creation APIs, duplicate detection and documented error responses.
- Password setup, reset and change forms with a mock CAPTCHA, browser-bound forms, one-time email OTPs, cooldown and attempt limits.
- A provisioner-authenticated mock mailbox for invitations and OTPs. No messages are sent to real email addresses.
- Persistent provisioned users and Argon2 password overrides in a separate file, including the 365-day password lifetime for provisioned administrators.
- Account API Postman collection and deployment instructions.

### Compatibility

- Existing YAML users, self-registration storage, Web/Mobile PKCE, password grants for ordinary users, refresh, introspection, revocation, logout and APIGW settings are retained.
- Account APIs are disabled until their separate provisioner secret is configured. Existing YAML and mobile Postman configuration need no replacement.
- In account API mode, `admin.*` is reserved for provisioned admins and password-grant login is refused for those names. New provisioned accounts require password setup and cannot use quick-login shortcuts.
- Password changes invalidate the affected user's mock codes, access/refresh tokens and SSO sessions. The application's own tokens are outside the mock's control.

### Known dependency advisory

- `cargo audit` reports the pre-existing `rsa 0.9.10` advisory `RUSTSEC-2023-0071`. It is not suppressed by this change. The existing signing implementation is unchanged.
