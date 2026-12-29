package com.example.authserver.account;

import com.example.authserver.user.AppUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;

/**
 * Creates and redeems one-time email links. The raw token (256 random bits) goes only into the email;
 * the database keeps its SHA-256 hash. A link works once, until it expires, and a new link of the same
 * kind cancels the older ones.
 */
@Service
public class UserTokenService {

    private final UserTokenRepository repository;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public UserTokenService(UserTokenRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    /** Returns the raw token, to be put into a link. */
    @Transactional
    public String create(AppUser user, UserToken.Purpose purpose, Duration validFor) {
        Instant now = clock.instant();
        repository.invalidateOpen(user.getId(), purpose, now);
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
        repository.save(new UserToken(user, purpose, hash(token), now.plus(validFor)));
        return token;
    }

    /** The user the token belongs to, if it is valid for this purpose; the token is used up. */
    @Transactional
    public Optional<AppUser> redeem(String token, UserToken.Purpose purpose) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }
        Instant now = clock.instant();
        return repository.findByTokenHash(hash(token))
                .filter(t -> t.getPurpose() == purpose && t.isUsableAt(now))
                .map(t -> {
                    t.markUsed(now);
                    return t.getUser();
                });
    }

    /** Is the token valid (without using it up)? For showing the form before the user submits. */
    @Transactional(readOnly = true)
    public boolean isValid(String token, UserToken.Purpose purpose) {
        return token != null && !token.isBlank() && repository.findByTokenHash(hash(token))
                .filter(t -> t.getPurpose() == purpose && t.isUsableAt(clock.instant()))
                .isPresent();
    }

    static String hash(String token) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
