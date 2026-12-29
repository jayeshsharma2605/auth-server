package com.example.authserver.security;

import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.ApplicationRepository;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Set;

/**
 * Makes every ACCESS TOKEN application-specific. Called by the authorization server just before it
 * signs a token (at /oauth2/token, for the code and for every refresh).
 *
 * The client says which application the token is for by asking for that application's name as a
 * scope, e.g.  scope=openid profile email student-api
 *
 *   aud          = ["student-api"]            only student-api should accept this token
 *   authorities  = what the user may do IN student-api (ApplicationAuthorities), nothing else
 *   ver          = the user's token_version   (instant revocation, checked by the API)
 *
 * Rules:
 *   - one application per access token: asking for two is rejected (invalid_scope), so a token
 *     for student-api can never carry another application's permissions
 *   - no application scope (only openid/profile/email): an identity-only token, e.g. for /userinfo
 *   - ID tokens are not touched here: they are read by the client, not by APIs
 */
@Component
public class AccessTokenClaimsCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    public static final String AUTHORITIES_CLAIM = "authorities";
    public static final String VERSION_CLAIM = "ver";

    /** Standard OpenID Connect scopes: about the user's identity, never an application. */
    private static final Set<String> IDENTITY_SCOPES = Set.of(
            OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL, OidcScopes.ADDRESS, OidcScopes.PHONE);

    /** token_version that never matches: used when the user is disabled, locked or gone. */
    static final int NO_ACTIVE_USER = -1;

    private final ApplicationRepository applicationRepository;
    private final ApplicationAuthorities applicationAuthorities;
    private final AppUserRepository appUserRepository;

    public AccessTokenClaimsCustomizer(ApplicationRepository applicationRepository,
                                       ApplicationAuthorities applicationAuthorities,
                                       AppUserRepository appUserRepository) {
        this.applicationRepository = applicationRepository;
        this.applicationAuthorities = applicationAuthorities;
        this.appUserRepository = appUserRepository;
    }

    @Override
    public void customize(JwtEncodingContext context) {
        if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
            return;                                     // ID token: leave as is
        }
        if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {
            return;                                     // an app acting as itself: there is no user
        }

        String username = context.getPrincipal().getName();
        List<String> applications = requestedApplications(context.getAuthorizedScopes());

        if (applications.size() > 1) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE,
                    "Request an access token for one application at a time, not " + applications, null));
        }

        context.getClaims().claim(VERSION_CLAIM, tokenVersion(username));

        if (applications.isEmpty()) {
            return;                                     // identity-only token (aud stays the client id)
        }

        String application = applications.getFirst();
        context.getClaims()
                .audience(List.of(application))
                .claim(AUTHORITIES_CLAIM, List.copyOf(applicationAuthorities.forApplication(username, application)));
    }

    /** Granted scopes that are names of registered applications (identity scopes left out). */
    private List<String> requestedApplications(Set<String> authorizedScopes) {
        return authorizedScopes.stream()
                .filter(scope -> !IDENTITY_SCOPES.contains(scope))
                .filter(scope -> applicationRepository.findByName(scope).isPresent())
                .sorted()
                .toList();
    }

    private int tokenVersion(String username) {
        return appUserRepository.findActiveTokenVersion(username).orElse(NO_ACTIVE_USER);
    }
}
