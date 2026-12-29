package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.authentication.event.AuthenticationFailureBadCredentialsEvent;
import org.springframework.security.authentication.event.AuthenticationSuccessEvent;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LoginAttemptServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-30T10:00:00Z");

    private final AppUserRepository users = mock(AppUserRepository.class);
    private final AppUser student = new AppUser("student1", "{bcrypt}hash");
    private final LoginAttemptService service = new LoginAttemptService(
            users, new AuditLog(), Clock.fixed(NOW, ZoneOffset.UTC), 3, Duration.ofMinutes(15));

    LoginAttemptServiceTest() {
        when(users.findByUsername("student1")).thenReturn(Optional.of(student));
        when(users.findByUsername("nobody")).thenReturn(Optional.empty());
    }

    @Test
    void wrongPasswordsBelowTheLimitAreOnlyCounted() {
        wrongPassword("student1");
        wrongPassword("student1");

        assertThat(student.getFailedLoginAttempts()).isEqualTo(2);
        assertThat(student.isLockedAt(NOW)).isFalse();
    }

    @Test
    void reachingTheLimitLocksTheAccountForTheLockDuration() {
        wrongPassword("student1");
        wrongPassword("student1");
        wrongPassword("student1");

        assertThat(student.getLockedUntil()).isEqualTo(NOW.plus(Duration.ofMinutes(15)));
        assertThat(student.isLockedAt(NOW.plus(Duration.ofMinutes(14)))).isTrue();
        assertThat(student.isLockedAt(NOW.plus(Duration.ofMinutes(16)))).isFalse();
        assertThat(student.getFailedLoginAttempts()).isZero();          // counting starts again after the lock
    }

    @Test
    void correctPasswordForgetsEarlierFailures() {
        wrongPassword("student1");
        wrongPassword("student1");

        service.onLogin(new AuthenticationSuccessEvent(
                UsernamePasswordAuthenticationToken.authenticated("student1", null, List.of())));

        assertThat(student.getFailedLoginAttempts()).isZero();
        assertThat(student.getLockedUntil()).isNull();
    }

    @Test
    void unknownUsernameIsIgnored() {
        wrongPassword("nobody");                                        // no exception, nothing to update
    }

    private void wrongPassword(String username) {
        service.onWrongPassword(new AuthenticationFailureBadCredentialsEvent(
                UsernamePasswordAuthenticationToken.unauthenticated(username, "wrong"),
                new BadCredentialsException("Bad credentials")));
    }
}
