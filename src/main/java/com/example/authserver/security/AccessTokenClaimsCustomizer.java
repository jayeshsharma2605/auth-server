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

import java.util.ArrayList;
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
 * A user who is disabled, locked or deleted gets NO token at all (invalid_grant): this is what makes a
 * refresh fail right after an admin disables someone, even if the client still holds a refresh token.
 *
 * Rules:
 *   - one application per access token: asking for two is rejected (invalid_scope), so a token
 *     for student-api can never carry another application's permissions
 *   - no application scope (only openid/profile/email): an identity-only token, e.g. for /userinfo
 *   - ID tokens are not touched here: they are read by the client, not by APIs (IdTokenClaimsCustomizer)
 *
 * Not a bean on its own: TokenCustomizerConfig combines it with IdTokenClaimsCustomizer into the ONE
 * customizer bean the authorization server accepts.
 */
public class AccessTokenClaimsCustomizer implements OAuth2TokenCustomizer<JwtEncodingContext> {

    public static final String AUTHORITIES_CLAIM = "authorities";
    public static final String VERSION_CLAIM = "ver";
    /** Client setting: what a SERVICE token of this client may do in an application (comma-separated). */
    public static final String CLIENT_AUTHORITIES_SETTING_PREFIX = "app.client-authorities.";

    /** Standard OpenID Connect scopes: about the user's identity, never an application. */
    private static final Set<String> IDENTITY_SCOPES = Set.of(
            OidcScopes.OPENID, OidcScopes.PROFILE, OidcScopes.EMAIL, OidcScopes.ADDRESS, OidcScopes.PHONE);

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
            customizeServiceToken(context);             // an app acting as itself: there is no user
            return;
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
        // Plain ArrayLists on purpose: the token's claims are stored as JSON (with their Java types) in
        // oauth2_authorization and read back through an allowlist (e.g. by /userinfo). ArrayList is on it;
        // List.of()/List.copyOf() create JDK-internal ImmutableCollections types that are NOT, and the
        // read fails with "Could not resolve type id 'java.util.ImmutableCollections$List12'".
        context.getClaims()
                .audience(new ArrayList<>(List.of(application)))
                .claim(AUTHORITIES_CLAIM, new ArrayList<>(applicationAuthorities.forApplication(username, application)));
    }

    /**
     * A service token (client_credentials): an application calling another one as ITSELF, e.g. student-api
     * creating its users through auth-server's admin API. No user, so no "ver". Its authorities are
     * configured on the client, per application, as the client setting
     *   app.client-authorities.<application> = "user:read,user:manage"
     */
    private void customizeServiceToken(JwtEncodingContext context) {
        List<String> applications = requestedApplications(context.getAuthorizedScopes());
        if (applications.size() > 1) {
            throw new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_SCOPE,
                    "Request an access token for one application at a time, not " + applications, null));
        }
        if (applications.isEmpty()) {
            return;
        }
        String application = applications.getFirst();
        Object configured = context.getRegisteredClient().getClientSettings()
                .getSetting(CLIENT_AUTHORITIES_SETTING_PREFIX + application);
        List<String> authorities = new ArrayList<>();
        if (configured instanceof String list && !list.isBlank()) {
            for (String authority : list.split(",")) {
                authorities.add(authority.trim());
            }
        }
        context.getClaims()
                .audience(new ArrayList<>(List.of(application)))
                .claim(AUTHORITIES_CLAIM, authorities);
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
        return appUserRepository.findActiveTokenVersion(username)
                .orElseThrow(() -> new OAuth2AuthenticationException(new OAuth2Error(OAuth2ErrorCodes.INVALID_GRANT,
                        "The user account is not active", null)));
    }
}
