# auth-server

A generic OpenID Connect identity provider (single sign-on) built with **Spring Boot 4** and the
**Spring Security 7 Authorization Server**. Any number of applications can trust it: users log in
once, here, and get access tokens that carry only what they may do in the application the token is for.

| | |
|---|---|
| URL | `http://auth-server:9000` (add `127.0.0.1 auth-server` to `/etc/hosts`) |
| Database | PostgreSQL `auth_db`, schema managed by Flyway (`db/migration`, dev data in `db/dev-seed`) |
| Secrets | `src/main/resources/local.properties` (git-ignored) or environment variables |
| Signing key | `keys/auth-server-signing.p12` (git-ignored), see [keys/README.md](keys/README.md) |
| Monitoring | `http://127.0.0.1:9091/actuator/health` and `/actuator/prometheus` (own port, this machine only) |

## See it working with real applications

- [spring-security-project](https://github.com/jayeshsharma2605/spring-security-project): the `student-api` resource server that trusts these tokens
- [demo-client](https://github.com/jayeshsharma2605/demo-client): a web app that logs in here, refreshes tokens and does single logout

## Run it locally

1. Create the database `auth_db` in PostgreSQL.
2. Create the signing keystore (command in [keys/README.md](keys/README.md)).
3. Create `src/main/resources/local.properties`:

   ```properties
   spring.profiles.active=dev
   spring.datasource.password=...
   app.auth-server.signing-key.password=...
   # dev clients (see DevClientInitializer); generate with: openssl rand -base64 32
   app.dev.demo-client-secret=...
   app.dev.student-api-secret=...
   ```

4. `./mvnw spring-boot:run`, then open `http://auth-server:9000`.

On the first start an admin is created (`admin`); its password is `app.bootstrap.admin.password`, or a
random one printed **once** in the log. Lost it? Set `app.bootstrap.admin.password` and
`app.bootstrap.admin.reset-password=true`, restart once, then remove the switch.

The **dev** profile also registers the test clients (`postman`, `demo-client`, `student-api`) and the
demo users `student1` and `trainee1` (password `app.dev.demo-password`).

## The model

| Table | Meaning |
|---|---|
| `application` | An API that trusts auth-server (`student-api`, …, and `auth-server` itself). Its name is the **scope** a client asks for and the token **audience** |
| `app_permission` | One thing a user may do in one application (`student:read`) |
| `app_role` | A bundle of permissions in one application (`STUDENT`), or a global role |
| `app_user` | A person: username (the token's `sub`), BCrypt password, profile, status, MFA |
| `oauth2_registered_client` | A client app that logs users in (redirect URIs, secret hash, token lifetimes) |
| `oauth2_authorization` | Every issued code / access / refresh / ID token (deleted on revocation, cleaned up when expired) |

An **access token is for one application**. A client asks for `scope=openid profile email student-api`
and gets:

```json
{ "sub": "student1", "aud": "student-api",
  "authorities": ["ROLE_STUDENT", "student:read", "student_profile:read_own"],
  "ver": 0 }
```

Asking for two applications in one token is refused (`invalid_scope`).

## Endpoints

| | |
|---|---|
| Discovery | `/.well-known/openid-configuration` |
| Authorize / token | `/oauth2/authorize`, `/oauth2/token` (authorization code + **PKCE required**, refresh tokens rotated) |
| Keys | `/oauth2/jwks` |
| User info | `/userinfo` |
| Introspection | `/oauth2/introspect` (APIs ask "is this token still active?") |
| Logout | `/connect/logout` (OpenID Connect RP-initiated logout: ends the SSO session) |
| Pages | `/login`, `/login/mfa`, `/register`, `/forgot-password`, `/` (my account), `/account/password`, `/account/mfa` |

## Admin API

Call with an access token for application `auth-server` (scope `auth-server`) of a user with the
`auth-server` role `ADMIN`. Every action is written to the audit log.

| Method and path | Permission | Does |
|---|---|---|
| `GET /api/admin/users` | `user:read` | All accounts with status and roles |
| `POST /api/admin/users` | `user:manage` | Create an account |
| `GET /api/admin/users/{u}` | `user:read` | One account |
| `POST /api/admin/users/{u}/roles` `{"application","role"}` | `user:manage` | Grant a role |
| `DELETE /api/admin/users/{u}/roles/{app}/{role}` | `user:manage` | Remove a role |
| `POST /api/admin/users/{u}/revoke` | `user:manage` | Log out everywhere (all tokens and sessions) |
| `POST /api/admin/users/{u}/disable` · `/enable` | `user:manage` | Disable (+ revoke) / enable |
| `POST /api/admin/users/{u}/lock` · `/unlock` | `user:manage` | Lock (+ revoke) / unlock (also ends a lockout) |
| `PUT /api/admin/users/{u}/password` `{"password"}` | `user:manage` | Set a password (+ revoke) |
| `POST /api/admin/users/{u}/mfa/reset` | `user:manage` | Lost phone: MFA off, recovery codes deleted (+ revoke) |
| `GET /api/admin/applications` | `application:manage` | Applications with permissions and roles |
| `POST /api/admin/applications` | `application:manage` | Register an application |
| `POST /api/admin/applications/{app}/permissions` | `application:manage` | Add a permission |
| `POST /api/admin/applications/{app}/roles` | `application:manage` | Add a role with permissions |
| `PUT /api/admin/applications/{app}/roles/{role}/permissions` | `application:manage` | Replace a role's permissions |
| `GET /api/admin/clients` | `client:manage` | All clients (no secrets) |
| `POST /api/admin/clients` | `client:manage` | Register a client; a confidential client's secret is returned **once**. `"thirdParty": true` shows the consent screen |
| `DELETE /api/admin/clients/{clientId}` | `client:manage` | Remove a client with its tokens and consents |

## Security features

| Feature | How |
|---|---|
| Revocation | Disable, lock, password change or `revoke` → `token_version` + 1, all `oauth2_authorization` rows deleted (refresh tokens die), all login sessions ended. auth-server's own endpoints reject old tokens at once (`ver` check); APIs see `active=false` at `/oauth2/introspect` |
| Inactive users | A disabled or locked user gets no token, not even by refresh (`invalid_grant`) |
| Brute force | 5 failed attempts (password or MFA code) lock the account for 15 minutes (`app.security.login.*`) |
| MFA | Optional per user: authenticator-app codes (TOTP, RFC 6238) after the password, enforced before any client gets a code. 10 one-time recovery codes (shown once, stored hashed) for a lost phone; admins can reset MFA |
| Self-service | Sign up (inactive until the email link is clicked, no roles until an admin grants them), forgot / reset / change password. Email links are single-use, stored only as SHA-256 hashes |
| Key rotation | `signing-key.previous-aliases` keeps old public keys in the JWKS while only the current key signs |
| HTTPS | Profile `prod`: HTTPS redirect, secure cookies, forwarded headers, no error details |
| Cookies | HttpOnly, SameSite=Lax; CSRF protection on every form |
| Audit | Logger `AUDIT`: logins, failures, lockouts, registrations, resets, MFA changes, admin actions |
| Rate limiting | At most 30 POSTs per minute per IP to login, MFA, sign-up, reset and token endpoints (429 + Retry-After) |
| Metrics | Every audit event is counted: `auth_events_total{action=...}` at `/actuator/prometheus` |
| Housekeeping | `CleanupJob` deletes expired authorizations and used email links every hour |

## Email

In development (`app.mail.mode=log`) emails are **written to the log** (logger `EMAIL`); open the
verification / reset link from there. For real email set `app.mail.mode=smtp`, `app.mail.from` and the
standard `spring.mail.*` settings (host, port, username; the password in `local.properties` or an
environment variable). See `mail/SmtpEmailSender`.

## Tests

`./mvnw test` runs the unit tests and `LoginToRevocationFlowTest`: login → authorization code + PKCE →
token → claims → `/userinfo` → refresh rotation → introspection → revoke, plus lockout and
disabled-user cases, against `auth_db` (rolled back).

## Production checklist

- `SPRING_PROFILES_ACTIVE=prod`, `AUTH_SERVER_ISSUER=https://...`, DB and signing-key variables
- Never the `dev` profile (it registers test clients and demo users)
- `app.mail.mode=smtp` with real SMTP settings
- The management port (9091) reachable only from the monitoring network
- Register clients and applications through the admin API
- Send the `AUDIT` logger to its own log store
