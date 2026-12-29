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
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationConsentService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.JdbcRegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;

import java.io.InputStream;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.UUID;

@Configuration
public class AuthorizationServerConfig {
    private static final Logger logger = LoggerFactory.getLogger(AuthorizationServerConfig.class);

    /**
     * The key that signs every token. Loaded from a PKCS12 keystore, so it is the SAME after every
     * restart and on every instance: tokens stay valid, and the "kid" is stable (= the alias).
     *
     * Rotation later: add the new key to the keystore, sign with it, and keep publishing the old
     * public key in the JWKSet until the last token signed with it has expired.
     *
     * No keystore configured (location empty): a temporary key is generated, with a warning.
     */
    @Bean
    public JWKSource<SecurityContext> jwksource(ResourceLoader resourceLoader,
                                                @Value("${app.auth-server.signing-key.location:}") String location,
                                                @Value("${app.auth-server.signing-key.alias:auth-server}") String alias,
                                                @Value("${app.auth-server.signing-key.password:}") String password)
            throws Exception {
        RSAKey rsaKey = location.isBlank()
                ? temporaryKey()
                : keyFromKeystore(resourceLoader.getResource(location), alias, password.toCharArray());
        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    private RSAKey keyFromKeystore(Resource keystore, String alias, char[] password) throws Exception {
        if (!keystore.exists()) {
            throw new IllegalStateException("Signing keystore not found: " + keystore
                    + " - create it (see keys/README.md) or set app.auth-server.signing-key.location");
        }
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = keystore.getInputStream()) {
            store.load(in, password);
        }
        if (!(store.getKey(alias, password) instanceof RSAPrivateKey privateKey)) {
            throw new IllegalStateException("No RSA private key with alias '" + alias + "' in " + keystore);
        }
        RSAPublicKey publicKey = (RSAPublicKey) store.getCertificate(alias).getPublicKey();

        logger.info("Token signing key loaded from keystore: kid={}", alias);
        return new RSAKey.Builder(publicKey)
                .privateKey(privateKey)
                .keyID(alias)                                  // stable key id = alias
                .build();
    }

    private RSAKey temporaryKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair keyPair = generator.generateKeyPair();
        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                .privateKey((RSAPrivateKey) keyPair.getPrivate())
                .keyID(UUID.randomUUID().toString())
                .build();
        logger.warn("No signing keystore configured: using a TEMPORARY key (kid={}). "
                + "Every restart invalidates all tokens.", rsaKey.getKeyID());
        return rsaKey;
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

    /** Registered client apps, stored in oauth2_registered_client. Clients are DATA, not code. */
    @Bean
    public RegisteredClientRepository registeredClientRepository(JdbcTemplate jdbcTemplate) {
        return new JdbcRegisteredClientRepository(jdbcTemplate);
    }

    /** Codes, access/ID/refresh tokens per login, stored in oauth2_authorization (survive restarts). */
    @Bean
    public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbcTemplate,
                                                           RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationService(jdbcTemplate, clients);
    }

    /** Scopes a user approved for a client, stored in oauth2_authorization_consent. */
    @Bean
    public OAuth2AuthorizationConsentService authorizationConsentService(JdbcTemplate jdbcTemplate,
                                                                         RegisteredClientRepository clients) {
        return new JdbcOAuth2AuthorizationConsentService(jdbcTemplate, clients);
    }
}
