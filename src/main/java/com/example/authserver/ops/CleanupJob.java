package com.example.authserver.ops;

import com.example.authserver.account.UserTokenRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;

/**
 * Housekeeping, every app.cleanup.interval (default 1 hour):
 *
 *   oauth2_authorization  a row lives as long as its longest-lived token (code, access, refresh, ID token).
 *                         When ALL of them expired more than grace ago, nothing can use it any more.
 *                         Without this the table grows by one row per login, forever.
 *   user_token            used or expired email links
 *
 * Several auth-server instances may run it at the same time: deleting the same expired rows twice is harmless.
 */
@Component
public class CleanupJob {

    private static final Logger log = LoggerFactory.getLogger(CleanupJob.class);

    private final JdbcTemplate jdbcTemplate;
    private final UserTokenRepository userTokens;
    private final Clock clock;
    private final Duration grace;

    public CleanupJob(JdbcTemplate jdbcTemplate, UserTokenRepository userTokens, Clock clock,
                      @Value("${app.cleanup.grace:1h}") Duration grace) {
        this.jdbcTemplate = jdbcTemplate;
        this.userTokens = userTokens;
        this.clock = clock;
        this.grace = grace;
    }

    @Scheduled(initialDelayString = "${app.cleanup.initial-delay:1m}", fixedDelayString = "${app.cleanup.interval:1h}")
    @Transactional
    public void run() {
        Instant now = clock.instant();
        // GREATEST ignores NULLs (tokens that were never issued). Rows with no token at all (a consent
        // screen still open) have no expiry and are left alone.
        int authorizations = jdbcTemplate.update("""
                DELETE FROM oauth2_authorization
                WHERE GREATEST(authorization_code_expires_at, access_token_expires_at,
                               refresh_token_expires_at, oidc_id_token_expires_at) < ?
                """, java.sql.Timestamp.from(now.minus(grace)));
        int links = userTokens.deleteUsedOrExpired(now);
        if (authorizations > 0 || links > 0) {
            log.info("Cleanup: {} expired authorization(s), {} used/expired email link(s) deleted", authorizations, links);
        }
    }
}
