-- Brute-force protection for the login page.
-- Every wrong password increases failed_login_attempts; at the limit (app.security.login.max-failed-attempts)
-- the account is locked until locked_until and the counter starts again. A correct password resets it.
-- This is a TEMPORARY lock, separate from account_non_locked (a permanent lock set by an admin).
ALTER TABLE app_user
    ADD COLUMN failed_login_attempts INTEGER     NOT NULL DEFAULT 0,
    ADD COLUMN locked_until          TIMESTAMPTZ;
