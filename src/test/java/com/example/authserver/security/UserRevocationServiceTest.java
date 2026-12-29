package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import org.junit.jupiter.api.Test;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class UserRevocationServiceTest {

    private final AppUserRepository users = mock(AppUserRepository.class);
    private final JdbcTemplate jdbc = mock(JdbcTemplate.class);
    private final SessionRegistry sessions = new SessionRegistryImpl();
    private final PasswordEncoder encoder = mock(PasswordEncoder.class);
    private final UserRevocationService service = new UserRevocationService(users, jdbc, sessions, encoder);

    private final AppUser student = new AppUser("student1", "old-hash");
    private final UserDetails studentLogin = User.withUsername("student1").password("x").build();
    private final UserDetails otherLogin = User.withUsername("trainee1").password("x").build();

    UserRevocationServiceTest() {
        when(users.findByUsername("student1")).thenReturn(Optional.of(student));
        when(users.findByUsername("nobody")).thenReturn(Optional.empty());
        sessions.registerNewSession("session-a", studentLogin);
        sessions.registerNewSession("session-b", studentLogin);
        sessions.registerNewSession("session-c", otherLogin);
    }

    @Test
    void revokeAllBumpsVersionDeletesAuthorizationsAndEndsOnlyThatUsersSessions() {
        service.revokeAll("student1");

        assertThat(student.getTokenVersion()).isEqualTo(1);
        verify(jdbc).update("DELETE FROM oauth2_authorization WHERE principal_name = ?", "student1");
        assertThat(sessions.getSessionInformation("session-a").isExpired()).isTrue();
        assertThat(sessions.getSessionInformation("session-b").isExpired()).isTrue();
        assertThat(sessions.getSessionInformation("session-c").isExpired()).isFalse();
    }

    @Test
    void disableAlsoRevokes() {
        service.disable("student1");

        assertThat(student.isEnabled()).isFalse();
        assertThat(student.getTokenVersion()).isEqualTo(1);
    }

    @Test
    void passwordChangeStoresTheNewHashAndRevokes() {
        when(encoder.encode("new-password-1")).thenReturn("new-hash");

        service.changePassword("student1", "new-password-1");

        assertThat(student.getPassword()).isEqualTo("new-hash");
        assertThat(student.getTokenVersion()).isEqualTo(1);
    }

    @Test
    void unlockEndsAdminAndTemporaryLocks() {
        student.setAccountNonLocked(false);
        student.lockUntil(java.time.Instant.now().plusSeconds(600));

        service.unlock("student1");

        assertThat(student.isLockedAt(java.time.Instant.now())).isFalse();
    }

    @Test
    void unknownUserIsReported() {
        assertThatThrownBy(() -> service.revokeAll("nobody"))
                .isInstanceOf(UserRevocationService.UnknownUserException.class);
    }
}
