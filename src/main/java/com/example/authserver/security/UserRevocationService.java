package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.session.SessionInformation;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

/**
 * Account changes that must take effect EVERYWHERE, at once. Each one ends with revokeAll(user):
 *
 *   1. token_version + 1      -> every access token already issued carries an old "ver":
 *                                auth-server's own endpoints (/userinfo, admin API) reject it now;
 *                                other APIs stop accepting it when it expires (access tokens are short-lived)
 *   2. delete oauth2_authorization rows -> every refresh token and authorization code is gone:
 *                                no client can get a new access token for this user
 *   3. expire HTTP sessions   -> the SSO login at auth-server ends: the user must enter a password again
 *
 * Disabled and locked users also get no new tokens (AccessTokenClaimsCustomizer refuses them).
 */
@Service
public class UserRevocationService {

    private static final Logger log = LoggerFactory.getLogger(UserRevocationService.class);

    private final AppUserRepository appUserRepository;
    private final JdbcTemplate jdbcTemplate;
    private final SessionRegistry sessionRegistry;
    private final PasswordEncoder passwordEncoder;

    public UserRevocationService(AppUserRepository appUserRepository, JdbcTemplate jdbcTemplate,
                                 SessionRegistry sessionRegistry, PasswordEncoder passwordEncoder) {
        this.appUserRepository = appUserRepository;
        this.jdbcTemplate = jdbcTemplate;
        this.sessionRegistry = sessionRegistry;
        this.passwordEncoder = passwordEncoder;
    }

    /** Logs the user out of everything: all tokens, all sessions. The account stays usable. */
    @Transactional
    public void revokeAll(String username) {
        AppUser user = find(username);
        user.incrementTokenVersion();

        int authorizations = jdbcTemplate.update(
                "DELETE FROM oauth2_authorization WHERE principal_name = ?", username);
        int sessions = expireSessions(username);

        log.info("Revoked '{}': token_version={}, {} authorization(s) deleted, {} session(s) ended",
                username, user.getTokenVersion(), authorizations, sessions);
    }

    @Transactional
    public void disable(String username) {
        find(username).setEnabled(false);
        revokeAll(username);
    }

    @Transactional
    public void enable(String username) {
        find(username).setEnabled(true);
    }

    /** Lock by an admin (no time limit) - also revokes everything. */
    @Transactional
    public void lock(String username) {
        find(username).setAccountNonLocked(false);
        revokeAll(username);
    }

    /** Ends an admin lock AND a temporary lock after wrong passwords. */
    @Transactional
    public void unlock(String username) {
        AppUser user = find(username);
        user.setAccountNonLocked(true);
        user.clearFailedLogins();
    }

    /** New password: every session and token made with the old one ends. */
    @Transactional
    public void changePassword(String username, String newPassword) {
        find(username).setPassword(passwordEncoder.encode(newPassword));
        revokeAll(username);
    }

    private AppUser find(String username) {
        return appUserRepository.findByUsername(username)
                .orElseThrow(() -> new UnknownUserException(username));
    }

    private int expireSessions(String username) {
        int count = 0;
        for (Object principal : sessionRegistry.getAllPrincipals()) {
            if (principal instanceof UserDetails details && details.getUsername().equals(username)) {
                for (SessionInformation session : sessionRegistry.getAllSessions(principal, false)) {
                    session.expireNow();
                    count++;
                }
            }
        }
        return count;
    }

    public static class UnknownUserException extends RuntimeException {
        public UnknownUserException(String username) {
            super("No user '" + username + "'");
        }
    }
}
