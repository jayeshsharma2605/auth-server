package com.example.authserver.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.client.InMemoryRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;

@Configuration
public class AuthorizationServerConfig {
    private static final Logger logger = LoggerFactory.getLogger(AuthorizationServerConfig.class);

    /**
     * DEV: a new 2048-bit RSA key pair at every start, with a random key id ("kid").
     * Consequence: a restart makes every issued token invalid. A later step loads a fixed key
     * from a keystore instead, so tokens survive restarts and all instances share one key.
     */

    @Bean
    public JWKSource<SecurityContext> jwksource() throws Exception{
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();

        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                .privateKey((RSAPrivateKey) keyPair.getPrivate())
                .keyID(UUID.randomUUID().toString())
                .build();
        logger.info("Token signing key created (dev, in memory): kid={}", rsaKey.getKeyID());

        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    /** Verifies tokens with the same key; used by the OIDC /userinfo endpoint. */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    /** Issuer + default endpoint paths (/oauth2/authorize, /oauth2/token, /oauth2/jwks, ...). */
    @Bean
    public AuthorizationServerSettings authorizationServerSettings(@Value("${app.auth-server.issuer}")
                                                                       String issuer){
        return AuthorizationServerSettings.builder()
                .issuer(issuer)
                .build();
    }

   /**
    * TEMPORARY (7.2): one client kept in memory, so the authorization server can start.
    * 7.3 replaces this with clients stored in the database.
    *
    * "postman" is a PUBLIC client: it can't keep a secret, so it has none and must use PKCE.
    */

    @Bean
    public RegisteredClientRepository registeredClientRepository() {
        RegisteredClient postman = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId("postman")
                .clientAuthenticationMethod(ClientAuthenticationMethod.NONE)          // public client: no secret
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUri("https://oauth.pstmn.io/v1/callback")                   // the ONLY place a code may go
                .scope(OidcScopes.OPENID)                                            // turns on OIDC: an ID token is issued
                .scope(OidcScopes.PROFILE)
                .scope(OidcScopes.EMAIL)
                .scope("student-api")                                                // the application the token is for (used in 7.4)
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)                  // PKCE is mandatory
                        .requireAuthorizationConsent(false)     // own app: no "allow access?" screen
                        .build())
                .build();
        return new InMemoryRegisteredClientRepository(postman);
    }
}
