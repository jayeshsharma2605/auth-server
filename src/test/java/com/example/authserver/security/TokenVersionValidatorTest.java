package com.example.authserver.security;

import com.example.authserver.user.AppUserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class TokenVersionValidatorTest {

    private final AppUserRepository users = mock(AppUserRepository.class);
    private final TokenVersionValidator validator = new TokenVersionValidator(users);

    @Test
    void currentVersionIsAccepted() {
        when(users.findActiveTokenVersion("student1")).thenReturn(Optional.of(4));

        assertThat(validator.validate(token("student1", 4)).hasErrors()).isFalse();
    }

    @Test
    void olderVersionIsRejected() {
        when(users.findActiveTokenVersion("student1")).thenReturn(Optional.of(5));   // revoked since

        assertThat(validator.validate(token("student1", 4)).hasErrors()).isTrue();
    }

    @Test
    void inactiveUserIsRejected() {
        when(users.findActiveTokenVersion("student1")).thenReturn(Optional.empty());  // disabled or locked

        assertThat(validator.validate(token("student1", 4)).hasErrors()).isTrue();
    }

    @Test
    void tokenWithoutVersionIsNotCheckedHere() {
        Jwt clientToken = Jwt.withTokenValue("t").header("alg", "RS256").subject("some-client")
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();

        assertThat(validator.validate(clientToken).hasErrors()).isFalse();
    }

    private static Jwt token(String subject, int version) {
        return Jwt.withTokenValue("t").header("alg", "RS256").subject(subject).claim("ver", version)
                .issuedAt(Instant.now()).expiresAt(Instant.now().plusSeconds(60)).build();
    }
}
