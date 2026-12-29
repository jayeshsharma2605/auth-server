package com.example.authserver.security;

import com.example.authserver.user.AppUserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.event.EventListener;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Brute-force protection for the login page.
 *
 * Spring Security publishes an event after every password check. This service listens:
 *   wrong password  -> count it; at max-failed-attempts the account is locked for lock-duration
 *   right password  -> forget earlier failures
 * While locked, DatabaseUserDetailsService reports the account as locked, so even the RIGHT password
 * is refused until the time is up. An admin can end the lock early (POST /api/admin/users/{u}/unlock).
 *
 * Unknown usernames are not counted (there is no row), and the login page shows the same
 * "Bad credentials" message either way, so nobody learns which usernames exist.
 */
@Service
public class LoginAttemptService {

    private static final Logger log = LoggerFactory.getLogger(LoginAttemptService.class);

    private final AppUserRepository appUserRepository;
    private final AuditLog auditLog;
    private final Clock clock;
    private final int maxFailedAttempts;
    private final Duration lockDuration;

    public LoginAttemptService(AppUserRepository appUserRepository,
                               AuditLog auditLog,
                               Clock clock,
                               @Value("${app.security.login.max-failed-attempts:5}") int maxFailedAttempts,
                               @Value("${app.security.login.lock-duration:15m}") Duration lockDuration) {
        this.appUserRepository = appUserRepository;
        this.auditLog = auditLog;
        this.clock = clock;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockDuration = lockDuration;
    }

    @EventListener
    @Transactional
    public void onWrongPassword(AuthenticationFailureBadCredentialsEvent event) {
        recordFailure(event.getAuthentication().getName(), "password");
    }

    /**
     * One failed login step (wrong password, or wrong MFA code) for this user.
     * Returns true if the account is now locked.
     */
    @Transactional
    public boolean recordFailure(String username, String what) {
        return appUserRepository.findByUsername(username).map(user -> {
            int attempts = user.recordFailedLogin();
            auditLog.event("LOGIN_FAILED", "-", username, "wrong " + what + ", attempt " + attempts);
            if (attempts >= maxFailedAttempts) {
                Instant until = clock.instant().plus(lockDuration);
                user.lockUntil(until);
                log.warn("Login: '{}' locked until {} after {} failed attempts", username, until, maxFailedAttempts);
                auditLog.event("ACCOUNT_LOCKED", "-", username, "until " + until);
                return true;
            }
            return false;
        }).orElseGet(() -> {
            auditLog.event("LOGIN_FAILED", "-", username, "unknown user");
            return false;
        });
    }

    @EventListener
    @Transactional
    public void onLogin(AuthenticationSuccessEvent event) {
        // Only password logins; bearer-token requests (e.g. /userinfo) also raise success events
        if (!(event.getAuthentication() instanceof UsernamePasswordAuthenticationToken)) {
            return;
        }
        loginSucceeded(event.getAuthentication().getName());
    }

    /**
     * Password correct. Without MFA the login is complete: forget earlier failures.
     * With MFA the counter is KEPT until the code is right too (mfaSucceeded); otherwise someone who knows
     * the password could guess codes forever by logging in again after every few wrong codes.
     */
    @Transactional
    public void loginSucceeded(String username) {
        appUserRepository.findByUsername(username).ifPresent(user -> {
            if (user.isMfaEnabled()) {
                auditLog.event("LOGIN_PASSWORD_OK", "-", username, "MFA code required");
                return;
            }
            user.clearFailedLogins();
            auditLog.event("LOGIN_OK", "-", username, null);
        });
    }

    /** MFA code correct: the login is complete. */
    @Transactional
    public void mfaSucceeded(String username) {
        appUserRepository.findByUsername(username).ifPresent(user -> {
            user.clearFailedLogins();
            auditLog.event("LOGIN_OK", "-", username, "with MFA");
        });
    }
}
