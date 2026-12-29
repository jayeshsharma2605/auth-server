package com.example.authserver.security;

import com.example.authserver.user.AppUserRepository;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;

/**
 * Instant revocation for access tokens presented to auth-server itself (/userinfo, admin API):
 * the token's "ver" must equal the user's CURRENT token_version, and the user must be active.
 * After a password change, disable or revoke, older tokens fail here at once.
 *
 * Tokens without "ver" (client_credentials: an app acting as itself, no user) are not checked here.
 */
public class TokenVersionValidator implements OAuth2TokenValidator<Jwt> {

    private static final OAuth2Error REVOKED = new OAuth2Error(OAuth2ErrorCodes.INVALID_TOKEN,
            "The token has been revoked", null);

    private final AppUserRepository appUserRepository;

    public TokenVersionValidator(AppUserRepository appUserRepository) {
        this.appUserRepository = appUserRepository;
    }

    @Override
    public OAuth2TokenValidatorResult validate(Jwt jwt) {
        Object ver = jwt.getClaim(AccessTokenClaimsCustomizer.VERSION_CLAIM);
        if (ver == null) {
            return OAuth2TokenValidatorResult.success();
        }
        if (!(ver instanceof Number tokenVersion)) {
            return OAuth2TokenValidatorResult.failure(REVOKED);
        }
        boolean current = appUserRepository.findActiveTokenVersion(jwt.getSubject())
                .map(version -> version == tokenVersion.intValue())
                .orElse(false);
        return current ? OAuth2TokenValidatorResult.success() : OAuth2TokenValidatorResult.failure(REVOKED);
    }
}
