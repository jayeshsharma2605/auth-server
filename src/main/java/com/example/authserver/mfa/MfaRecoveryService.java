package com.example.authserver.mfa;

import com.example.authserver.user.AppUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;

/**
 * MFA recovery codes: 10 codes like "K7QPM-3XHWD", each usable ONCE instead of an authenticator-app code.
 *
 *   made     when MFA is turned on, and on request (old ones stop working); shown to the user only then
 *   stored   as SHA-256 hashes (50 random bits each; guessing is also limited by the login lockout)
 *   used     at the code page (/login/mfa): accepted once, then marked used
 */
@Service
public class MfaRecoveryService {

    public static final int CODES = 10;
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";   // no 0/O, 1/I
    private static final int LENGTH = 10;

    private final MfaRecoveryCodeRepository repository;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public MfaRecoveryService(MfaRecoveryCodeRepository repository, Clock clock) {
        this.repository = repository;
        this.clock = clock;
    }

    /** New codes for this user (older ones are deleted). Returns them in readable form, e.g. "K7QPM-3XHWD". */
    @Transactional
    public List<String> generate(AppUser user) {
        repository.deleteByUser(user.getId());
        List<String> codes = new ArrayList<>();
        for (int i = 0; i < CODES; i++) {
            StringBuilder code = new StringBuilder();
            for (int c = 0; c < LENGTH; c++) {
                code.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
            }
            repository.save(new MfaRecoveryCode(user.getId(), hash(code.toString())));
            codes.add(code.substring(0, 5) + "-" + code.substring(5));
        }
        return codes;
    }

    /** True if this is one of the user's unused codes; it is then used up. */
    @Transactional
    public boolean redeem(AppUser user, String input) {
        String normalized = normalize(input);
        if (normalized.length() != LENGTH) {
            return false;
        }
        String hash = hash(normalized);
        for (MfaRecoveryCode code : repository.findByUserIdAndUsedAtIsNull(user.getId())) {
            if (MessageDigest.isEqual(code.getCodeHash().getBytes(StandardCharsets.US_ASCII),
                    hash.getBytes(StandardCharsets.US_ASCII))) {
                code.markUsed(clock.instant());
                return true;
            }
        }
        return false;
    }

    public long remaining(AppUser user) {
        return repository.countByUserIdAndUsedAtIsNull(user.getId());
    }

    @Transactional
    public void deleteAll(AppUser user) {
        repository.deleteByUser(user.getId());
    }

    /** Does the input look like a recovery code (rather than a 6-digit app code)? */
    public static boolean looksLikeRecoveryCode(String input) {
        return input != null && normalize(input).length() == LENGTH;
    }

    static String normalize(String input) {
        return input == null ? "" : input.replace("-", "").replace(" ", "").trim().toUpperCase();
    }

    static String hash(String code) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(code.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
