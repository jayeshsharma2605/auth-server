# auth-server

OpenID Connect identity provider (single sign-on) built with Spring Boot 4 and Spring Security 7's Authorization Server.

| | |
|---|---|
| URL | http://auth-server:9000 (add `127.0.0.1 auth-server` to `/etc/hosts`) |
| Database | PostgreSQL `auth_db`, schema managed by Flyway |
| Secrets | `src/main/resources/local.properties` (git-ignored) or env vars `DB_PASSWORD`, ... |

Run: `./mvnw spring-boot:run`
