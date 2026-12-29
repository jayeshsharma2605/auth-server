package com.example.authserver.config;

import com.example.authserver.security.AccessTokenClaimsCustomizer;
import com.example.authserver.security.ApplicationAuthorities;
import com.example.authserver.security.IdTokenClaimsCustomizer;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.ApplicationRepository;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;

/**
 * The authorization server uses exactly ONE OAuth2TokenCustomizer<JwtEncodingContext> bean
 * (two would fail at startup), so the two parts are combined here. Each part checks the token
 * type itself and ignores tokens that are not its concern:
 *
 *   AccessTokenClaimsCustomizer -> access token: aud, authorities (per application), ver
 *   IdTokenClaimsCustomizer     -> ID token: name, email, ... (per granted scope)
 */
@Configuration
public class TokenCustomizerConfig {

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> tokenCustomizer(ApplicationRepository applicationRepository,
                                                                    ApplicationAuthorities applicationAuthorities,
                                                                    AppUserRepository appUserRepository) {
        AccessTokenClaimsCustomizer accessToken =
                new AccessTokenClaimsCustomizer(applicationRepository, applicationAuthorities, appUserRepository);
        IdTokenClaimsCustomizer idToken = new IdTokenClaimsCustomizer(appUserRepository);

        return context -> {
            accessToken.customize(context);
            idToken.customize(context);
        };
    }
}
