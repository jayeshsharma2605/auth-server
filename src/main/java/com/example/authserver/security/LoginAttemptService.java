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
    private final Clock clock;
    private final int maxFailedAttempts;
    private final Duration lockDuration;

    public LoginAttemptService(AppUserRepository appUserRepository,
                               Clock clock,
                               @Value("${app.security.login.max-failed-attempts:5}") int maxFailedAttempts,
                               @Value("${app.security.login.lock-duration:15m}") Duration lockDuration) {
        this.appUserRepository = appUserRepository;
        this.clock = clock;
        this.maxFailedAttempts = maxFailedAttempts;
        this.lockDuration = lockDuration;
    }

    @EventListener
    @Transactional
    public void onWrongPassword(AuthenticationFailureBadCredentialsEvent event) {
        String username = event.getAuthentication().getName();
        appUserRepository.findByUsername(username).ifPresent(user -> {
            if (user.recordFailedLogin() >= maxFailedAttempts) {
                Instant until = clock.instant().plus(lockDuration);
                user.lockUntil(until);
                log.warn("Login: '{}' locked until {} after {} wrong passwords", username, until, maxFailedAttempts);
            }
        });
    }

    @EventListener
    @Transactional
    public void onLogin(AuthenticationSuccessEvent event) {
        // Only password logins; bearer-token requests (e.g. /userinfo) also raise success events
        if (!(event.getAuthentication() instanceof UsernamePasswordAuthenticationToken)) {
            return;
        }
        appUserRepository.findByUsername(event.getAuthentication().getName()).ifPresent(user -> {
            if (user.getFailedLoginAttempts() > 0 || user.getLockedUntil() != null) {
                user.clearFailedLogins();
            }
        });
    }
}
