package com.example.authserver.config.bootstrap;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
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
 *   postman : PUBLIC client (no secret, so it must use PKCE). Public clients get no refresh token.
 */
@Component
@Profile("dev")
@Order(3)
public class DevClientInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DevClientInitializer.class);

    private final RegisteredClientRepository clients;

    public DevClientInitializer(RegisteredClientRepository clients) {
        this.clients = clients;
    }

    @Override
    public void run(String... args) {
        if (clients.findByClientId("postman") != null) {
            return;                                      // already registered (every start after the first)
        }

        RegisteredClient postman = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("postman")
                .clientName("Postman (local testing)")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)          // public: no secret
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://oauth.pstmn.io/v1/callback")
                .scope(OidcScopes.OPENID)
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .scope("student-api")                                                // application it may get tokens for
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)                   // PKCE mandatory
                        .requireAuthorizationConsent(false)      // own test client: no consent screen
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofMinutes(15))
                        .build())
                .build();

        clients.save(postman);
        log.info("Dev: registered client 'postman'");
    }
}
