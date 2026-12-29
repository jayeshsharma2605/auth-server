package com.example.authserver.user;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface AppUserRepository extends JpaRepository<AppUser, Long> {

    Optional<AppUser> findByUsername(String username);

    boolean existsByUsername(String username);

    Optional<AppUser> findByEmailIgnoreCase(String email);

    boolean existsByEmailIgnoreCase(String email);

    java.util.List<AppUser> findAllByOrderByUsername();

    /** Does any user have this role in this application? (e.g. "auth-server", "ADMIN") */
    @Query("""
            select count(u) > 0 from AppUser u join u.roles r
            where r.application.name = :applicationName and r.name = :roleName""")
    boolean existsWithRole(@Param("applicationName") String applicationName,
                           @Param("roleName") String roleName);

    /**
     * token_version of an ACTIVE user (enabled, not locked, not expired); empty otherwise.
     * Goes into every access token as claim "ver" (instant revocation).
     */
    @Query("""
            select u.tokenVersion from AppUser u
            where u.username = :username
              and u.enabled = true and u.accountNonLocked = true and u.accountNonExpired = true""")
    Optional<Integer> findActiveTokenVersion(@Param("username") String username);
}
