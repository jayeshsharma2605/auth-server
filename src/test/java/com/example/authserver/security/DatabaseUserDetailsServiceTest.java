package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.Application;
import com.example.authserver.user.Permission;
import com.example.authserver.user.Role;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class DatabaseUserDetailsServiceTest {

    private final AppUserRepository repository = mock(AppUserRepository.class);
    private final DatabaseUserDetailsService service = new DatabaseUserDetailsService(repository, java.time.Clock.systemUTC());

    @Test
    void loginSessionCarriesOnlyAuthServersOwnAuthorities() {
        Application authServer = new Application("auth-server", null);
        Application studentApi = new Application("student-api", null);

        Role idpAdmin = new Role(authServer, "ADMIN", null);
        idpAdmin.getPermissions().add(new Permission(authServer, "user:manage", null));
        Role studentApiAdmin = new Role(studentApi, "ADMIN", null);
        studentApiAdmin.getPermissions().add(new Permission(studentApi, "student:write", null));

        AppUser admin = new AppUser("admin", "{bcrypt-hash}");
        admin.addRole(idpAdmin);
        admin.addRole(studentApiAdmin);
        when(repository.findByUsername("admin")).thenReturn(Optional.of(admin));

        UserDetails details = service.loadUserByUsername("admin");

        assertThat(details.getUsername()).isEqualTo("admin");
        assertThat(details.getPassword()).isEqualTo("{bcrypt-hash}");
        assertThat(details.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("ROLE_ADMIN", "user:manage");   // no student:write here
    }

    @Test
    void disabledUserIsLoadedAsDisabled() {
        AppUser user = new AppUser("gone", "{hash}");
        user.setEnabled(false);
        when(repository.findByUsername("gone")).thenReturn(Optional.of(user));

        assertThat(service.loadUserByUsername("gone").isEnabled()).isFalse();
    }

    @Test
    void unknownUserIsRejected() {
        when(repository.findByUsername("nobody")).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.loadUserByUsername("nobody"))
                .isInstanceOf(UsernameNotFoundException.class);
    }
}
