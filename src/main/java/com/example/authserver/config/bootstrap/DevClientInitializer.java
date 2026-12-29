package com.example.authserver.config.bootstrap;

import com.example.authserver.security.AccessTokenClaimsCustomizer;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.UUID;

/**
 * DEV ONLY ("dev" profile): registers the client apps used for local testing, if they are not registered yet.
 * In production, clients are registered through the admin API instead (later step).
 *
 *   postman     : PUBLIC client (no secret, so it must use PKCE). Public clients get no refresh token.
 *   demo-client : CONFIDENTIAL web app (has a secret, kept on its server). Gets refresh tokens, which are
 *                 ROTATED on every use. Short 2-minute access tokens so you can watch a refresh happen.
 *                 Registered post-logout URI, so "log out" ends the auth-server session too (single logout).
 *   student-api : the student API ITSELF, as a confidential client. It never logs users in. It asks
 *                 /oauth2/introspect "is this access token still active?", and manages its own users
 *                 through the admin API with service tokens (client_credentials, scope auth-server).
 */
@Component
@Profile("dev")
@Order(3)
public class DevClientInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DevClientInitializer.class);

    private final RegisteredClientRepository clients;
    private final PasswordEncoder passwordEncoder;
    private final String demoClientSecret;
    private final String studentApiSecret;

    public DevClientInitializer(RegisteredClientRepository clients,
                                PasswordEncoder passwordEncoder,
                                @Value("${app.dev.demo-client-secret:}") String demoClientSecret,
                                @Value("${app.dev.student-api-secret:}") String studentApiSecret) {
        this.clients = clients;
        this.passwordEncoder = passwordEncoder;
        this.demoClientSecret = demoClientSecret;
        this.studentApiSecret = studentApiSecret;
    }

    @Override
    public void run(String... args) {
        registerOrUpdate(postman());
        if (demoClientSecret.isBlank()) {
            log.warn("Dev: app.dev.demo-client-secret is not set - 'demo-client' not registered");
        } else {
            registerOrUpdate(demoClient());
        }
        if (studentApiSecret.isBlank()) {
            log.warn("Dev: app.dev.student-api-secret is not set - 'student-api' (introspection) not registered");
        } else {
            registerOrUpdate(studentApi());
        }
    }

    /**
     * New client: register it. Already registered: bring its scopes, URIs and token settings up to date
     * with the code below (keeping its id and secret), so changes here apply on the next start.
     */
    private void registerOrUpdate(RegisteredClient client) {
        RegisteredClient existing = clients.findByClientId(client.getClientId());
        if (existing == null) {
            clients.save(client);
            log.info("Dev: registered client '{}'", client.getClientId());
            return;
        }
        clients.save(RegisteredClient.from(existing)
                .scopes(scopes -> { scopes.clear(); scopes.addAll(client.getScopes()); })
                .redirectUris(uris -> { uris.clear(); uris.addAll(client.getRedirectUris()); })
                .postLogoutRedirectUris(uris -> { uris.clear(); uris.addAll(client.getPostLogoutRedirectUris()); })
                .clientSettings(client.getClientSettings())
                .tokenSettings(client.getTokenSettings())
                .build());
    }

    private RegisteredClient postman() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("postman")
                .clientName("Postman (local testing)")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)          // public: no secret
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://oauth.pstmn.io/v1/callback")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .scope("student-api")                                                // applications it may get tokens for
                .scope("auth-server")                                                // the admin API (needs user:manage)
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)                   // PKCE mandatory
                        .requireAuthorizationConsent(false)      // own test client: no consent screen
                        .build())
                .tokenSettings(TokenSettings.builder()
                        // Short: other APIs only notice a revocation when the token expires
                        .accessTokenTimeToLive(Duration.ofMinutes(5))
                        .build())
                .build();
    }

    private RegisteredClient studentApi() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("student-api")
                .clientName("Student API (token introspection)")
                .clientSecret(passwordEncoder.encode(studentApiSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                // Service tokens (client_credentials) for auth-server's admin API: student-api creates and
                // manages ITS OWN users there (AdminCaller limits it to accounts with only student-api roles)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope("auth-server")
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(false)
                        .setting(AccessTokenClaimsCustomizer.CLIENT_AUTHORITIES_SETTING_PREFIX + "auth-server",
                                "user:read,user:manage")
                        .build())
                .tokenSettings(TokenSettings.builder().accessTokenTimeToLive(Duration.ofMinutes(5)).build())
                .build();
    }

    private RegisteredClient demoClient() {
        return RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("demo-client")
                .clientName("Demo web app (SSO test)")
                // Confidential: proves itself at /oauth2/token with its secret (HTTP Basic). Stored as a BCrypt hash.
                .clientSecret(passwordEncoder.encode(demoClientSecret))
                .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .redirectUri("http://127.0.0.1:8081/login/oauth2/code/idp")          // the ONLY place codes may go
                .postLogoutRedirectUri("http://127.0.0.1:8081/")                     // back here after single logout
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .scope("student-api")
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)                   // PKCE even for confidential clients (OAuth 2.1)
                        .requireAuthorizationConsent(false)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(2))   // short on purpose: watch the refresh
                        .refreshTokenTimeToLive(Duration.ofDays(7))
                        .reuseRefreshTokens(false)                      // ROTATION: every refresh gives a new refresh token
                        .build())
                .build();
    }
}
