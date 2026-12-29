package com.example.authserver.security;

import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.Application;
import com.example.authserver.user.ApplicationRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class AccessTokenClaimsCustomizerTest {

    private final ApplicationRepository applications = mock(ApplicationRepository.class);
    private final ApplicationAuthorities authorities = mock(ApplicationAuthorities.class);
    private final AppUserRepository users = mock(AppUserRepository.class);
    private final AccessTokenClaimsCustomizer customizer = new AccessTokenClaimsCustomizer(applications, authorities, users);

    AccessTokenClaimsCustomizerTest() {
        when(applications.findByName(anyString())).thenReturn(Optional.empty());
        when(applications.findByName("student-api")).thenReturn(Optional.of(new Application("student-api", null)));
        when(applications.findByName("library-api")).thenReturn(Optional.of(new Application("library-api", null)));
        when(authorities.forApplication("student1", "student-api"))
                .thenReturn(new TreeSet<>(Set.of("ROLE_STUDENT", "student:read")));
        when(users.findActiveTokenVersion("student1")).thenReturn(Optional.of(3));
    }

    @Test
    void accessTokenForOneApplicationGetsItsAudienceAuthoritiesAndVersion() {
        JwtClaimsSet claims = customize(OAuth2TokenType.ACCESS_TOKEN, Set.of("openid", "profile", "student-api"));

        assertThat(claims.getAudience()).containsExactly("student-api");
        assertThat(claims.<List<String>>getClaim("authorities")).containsExactly("ROLE_STUDENT", "student:read");
        assertThat(claims.<Integer>getClaim("ver")).isEqualTo(3);
    }

    @Test
    void identityOnlyTokenKeepsTheClientAudienceAndHasNoAuthorities() {
        JwtClaimsSet claims = customize(OAuth2TokenType.ACCESS_TOKEN, Set.of("openid", "email"));

        assertThat(claims.getAudience()).containsExactly("postman");
        assertThat(claims.hasClaim("authorities")).isFalse();
        assertThat(claims.<Integer>getClaim("ver")).isEqualTo(3);
    }

    @Test
    void twoApplicationsInOneTokenAreRejected() {
        assertThatThrownBy(() -> customize(OAuth2TokenType.ACCESS_TOKEN, Set.of("student-api", "library-api")))
                .isInstanceOf(OAuth2AuthenticationException.class);
    }

    @Test
    void disabledOrLockedUserGetsNoToken() {
        when(users.findActiveTokenVersion("student1")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> customize(OAuth2TokenType.ACCESS_TOKEN, Set.of("student-api")))
                .isInstanceOf(OAuth2AuthenticationException.class)
                .hasMessageContaining("not active");
    }

    @Test
    void idTokenIsNotChanged() {
        JwtClaimsSet claims = customize(new OAuth2TokenType("id_token"), Set.of("openid", "student-api"));

        assertThat(claims.hasClaim("authorities")).isFalse();
        assertThat(claims.hasClaim("ver")).isFalse();
    }

    /** Runs the customizer on a token for student1 issued to the "postman" client. */
    private JwtClaimsSet customize(OAuth2TokenType tokenType, Set<String> scopes) {
        JwtClaimsSet.Builder claims = JwtClaimsSet.builder()
                .issuer("http://auth-server:9000")
                .subject("student1")
                .audience(List.of("postman"));
        JwtEncodingContext context = JwtEncodingContext
                .with(JwsHeader.with(SignatureAlgorithm.RS256), claims)
                .principal(UsernamePasswordAuthenticationToken.authenticated("student1", null, List.of()))
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizedScopes(scopes)
                .tokenType(tokenType)
                .build();
        customizer.customize(context);
        return claims.build();
    }
}
