package com.example.authserver.config;

import com.example.authserver.security.TokenVersionValidator;
import com.example.authserver.user.AppUserRepository;
import com.nimbusds.jose.jwk.JWK;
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
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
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
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

@Configuration
public class AuthorizationServerConfig {
    private static final Logger logger = LoggerFactory.getLogger(AuthorizationServerConfig.class);

    /**
     * The key that SIGNS every token. Loaded from a PKCS12 keystore, so it is the SAME after every
     * restart and on every instance: tokens stay valid, and the "kid" is stable (= the alias).
     *
     * No keystore configured (location empty): a temporary key is generated, with a warning.
     */
    @Bean
    public RSAKey signingKey(ResourceLoader resourceLoader,
                             @Value("${app.auth-server.signing-key.location:}") String location,
                             @Value("${app.auth-server.signing-key.alias:auth-server}") String alias,
                             @Value("${app.auth-server.signing-key.password:}") String password) throws Exception {
        if (location.isBlank()) {
            return temporaryKey();
        }
        RSAKey key = keyFromKeystore(resourceLoader.getResource(location), alias, password.toCharArray());
        logger.info("Token signing key loaded from keystore: kid={}", alias);
        return key;
    }

    /**
     * The PUBLIC keys anyone may use to check a token, published at /oauth2/jwks:
     * the current signing key, plus the previous ones during a key rotation.
     *
     * Rotation, with no token suddenly failing:
     *   1. add a new key to the keystore (new alias, see keys/README.md)
     *   2. signing-key.alias = the new alias, signing-key.previous-aliases = the old alias, restart
     *      -> new tokens are signed with the new key; tokens signed with the old one still verify
     *   3. once the longest-lived old token has expired, empty previous-aliases and restart
     * Previous keys are published WITHOUT their private part, so they can never sign again.
     */
    @Bean
    public JWKSource<SecurityContext> jwkSource(RSAKey signingKey, ResourceLoader resourceLoader,
                                                @Value("${app.auth-server.signing-key.location:}") String location,
                                                @Value("${app.auth-server.signing-key.password:}") String password,
                                                @Value("${app.auth-server.signing-key.previous-aliases:}") List<String> previousAliases)
            throws Exception {
        List<JWK> keys = new ArrayList<>();
        keys.add(signingKey);
        for (String alias : previousAliases) {
            if (alias.isBlank() || alias.equals(signingKey.getKeyID())) {
                continue;
            }
            keys.add(keyFromKeystore(resourceLoader.getResource(location), alias.trim(), password.toCharArray())
                    .toPublicJWK());
            logger.info("Previous signing key still published for verification: kid={}", alias.trim());
        }
        return new ImmutableJWKSet<>(new JWKSet(keys));
    }

    /**
     * Signs tokens with the CURRENT key only. Its own bean on purpose: the authorization server uses this
     * JwtEncoder if one exists; otherwise it would build one from the JWKSource above, which during a
     * rotation holds several RSA keys and could not tell which one to sign with.
     */
    @Bean
    public JwtEncoder jwtEncoder(RSAKey signingKey) {
        return new NimbusJwtEncoder(new ImmutableJWKSet<>(new JWKSet(signingKey)));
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

    /**
     * Checks access tokens sent to auth-server's own /userinfo: signature (current or previous key),
     * expiry, issuer, and "ver" = the user's current token_version (instant revocation).
     */
    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource, AppUserRepository appUserRepository,
                                 @Value("${app.auth-server.issuer}") String issuer) {
        NimbusJwtDecoder decoder = (NimbusJwtDecoder) OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(issuer),
                new TokenVersionValidator(appUserRepository)));
        return decoder;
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
