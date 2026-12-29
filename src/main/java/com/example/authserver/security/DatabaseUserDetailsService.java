package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.RoleNames;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;

/**
 * Called by Spring Security on every login at auth-server's login page.
 * Spring Security then checks the BCrypt password and the account flags (enabled, locked, expired).
 *
 * The authorities loaded here are only the user's rights in auth-server ITSELF (e.g. "user:manage"
 * for its admin features). Rights in other applications are NOT put into the login session:
 * they are looked up per application when a token for that application is issued
 * (ApplicationAuthorities), so the SSO session stays the same whichever app the user goes to.
 *
 * Spring's own User class is used on purpose: the authorization server stores the logged-in user
 * as JSON in oauth2_authorization and only reads back classes on its allowlist; User is on it,
 * a custom class would fail there.
 */
@Service
public class DatabaseUserDetailsService implements UserDetailsService {

    private final AppUserRepository appUserRepository;
    private final Clock clock;

    public DatabaseUserDetailsService(AppUserRepository appUserRepository, Clock clock) {
        this.appUserRepository = appUserRepository;
        this.clock = clock;
    }

    @Override
    @Transactional(readOnly = true)
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        AppUser user = appUserRepository.findByUsername(username)
                // Same message for "no such user" and "wrong password": nobody learns which usernames exist
                .orElseThrow(() -> new UsernameNotFoundException("Bad credentials"));

        return User.withUsername(user.getUsername())
                .password(user.getPassword())                      // BCrypt hash
                .authorities(ApplicationAuthorities.of(user, RoleNames.AUTH_SERVER_APPLICATION).stream()
                        .map(SimpleGrantedAuthority::new)
                        .toList())
                .accountExpired(!user.isAccountNonExpired())
                .accountLocked(user.isLockedAt(clock.instant()))   // admin lock OR too many wrong passwords
                .credentialsExpired(!user.isCredentialsNonExpired())
                .disabled(!user.isEnabled())
                .build();
    }
}
