package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import org.springframework.security.oauth2.core.oidc.endpoint.OidcParameterNames;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

import java.util.Set;

/**
 * Puts the user's standard OpenID Connect identity claims into the ID TOKEN, according to the
 * scopes the client was granted (the client must ask for them, the user's data is not handed out
 * by default):
 *
 *   profile -> preferred_username, given_name, family_name, name
 *   email   -> email, email_verified
 *
 * The /userinfo endpoint answers with the same claims: by default it reads them from the ID token
 * of the authorization, filtered by the same scopes. So one place defines the user's identity
 * for every application.
 *
 * Access tokens are not touched here (AccessTokenClaimsCustomizer): APIs need permissions, not names.
 * A claim with no value (e.g. no family name stored) is simply left out.
 */
public class IdTokenClaimsCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    private final AppUserRepository appUserRepository;

    public IdTokenClaimsCustomizer(AppUserRepository appUserRepository) {
        this.appUserRepository = appUserRepository;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OidcParameterNames.ID_TOKEN.equals(context.getTokenType().getValue())) {
            return;                                     // access token: not here
        }
        appUserRepository.findByUsername(context.getPrincipal().getName())
                .ifPresent(user -> addIdentityClaims(context.getClaims(), context.getAuthorizedScopes(), user));
    }

    private static void addIdentityClaims(JwtClaimsSet.Builder claims, Set<String> scopes, AppUser user) {
        if (scopes.contains(OidcScopes.PROFILE)) {
            claims.claim(StandardClaimNames.PREFERRED_USERNAME, user.getUsername());
            putIfPresent(claims, StandardClaimNames.GIVEN_NAME, user.getGivenName());
            putIfPresent(claims, StandardClaimNames.FAMILY_NAME, user.getFamilyName());
            putIfPresent(claims, StandardClaimNames.NAME, fullName(user));
        }
        if (scopes.contains(OidcScopes.EMAIL) && user.getEmail() != null) {
            claims.claim(StandardClaimNames.EMAIL, user.getEmail());
            claims.claim(StandardClaimNames.EMAIL_VERIFIED, user.isEmailVerified());
        }
    }

    private static String fullName(AppUser user) {
        String name = ((user.getGivenName() == null ? "" : user.getGivenName()) + " "
                + (user.getFamilyName() == null ? "" : user.getFamilyName())).trim();
        return name.isEmpty() ? null : name;
    }

    // JWT claims must not be null: leave a claim out when there is no value
    private static void putIfPresent(JwtClaimsSet.Builder claims, String name, String value) {
        if (value != null && !value.isBlank()) {
            claims.claim(name, value);
        }
    }
}
