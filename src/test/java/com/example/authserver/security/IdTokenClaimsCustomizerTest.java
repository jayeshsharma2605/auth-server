package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.JwsHeader;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class IdTokenClaimsCustomizerTest {

    private static final OAuth2TokenType ID_TOKEN = new OAuth2TokenType("id_token");

    private final AppUserRepository users = mock(AppUserRepository.class);
    private final IdTokenClaimsCustomizer customizer = new IdTokenClaimsCustomizer(users);

    IdTokenClaimsCustomizerTest() {
        AppUser sam = new AppUser("student1", "{hash}");
        sam.setGivenName("Sam");
        sam.setFamilyName("Student");
        sam.setEmail("student1@example.com");
        sam.setEmailVerified(true);
        when(users.findByUsername("student1")).thenReturn(Optional.of(sam));
    }

    @Test
    void profileAndEmailScopesAddTheirClaims() {
        JwtClaimsSet claims = customize(ID_TOKEN, Set.of("openid", "profile", "email"));

        assertThat(claims.<String>getClaim("preferred_username")).isEqualTo("student1");
        assertThat(claims.<String>getClaim("given_name")).isEqualTo("Sam");
        assertThat(claims.<String>getClaim("family_name")).isEqualTo("Student");
        assertThat(claims.<String>getClaim("name")).isEqualTo("Sam Student");
        assertThat(claims.<String>getClaim("email")).isEqualTo("student1@example.com");
        assertThat(claims.<Boolean>getClaim("email_verified")).isTrue();
    }

    @Test
    void onlyTheGrantedScopesAreUsed() {
        JwtClaimsSet claims = customize(ID_TOKEN, Set.of("openid", "email"));

        assertThat(claims.hasClaim("email")).isTrue();
        assertThat(claims.hasClaim("name")).isFalse();
        assertThat(claims.hasClaim("given_name")).isFalse();
    }

    @Test
    void accessTokenIsNotChanged() {
        JwtClaimsSet claims = customize(OAuth2TokenType.ACCESS_TOKEN, Set.of("openid", "profile", "email"));

        assertThat(claims.hasClaim("email")).isFalse();
        assertThat(claims.hasClaim("name")).isFalse();
    }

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
