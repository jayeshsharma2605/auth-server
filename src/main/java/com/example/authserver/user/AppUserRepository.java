package com.example.authserver.user;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

public interface AppUserRepository extends JpaRepository<AppUser, Long> {

    Optional<AppUser> findByUsername(String username);

    boolean existsByUsername(String username);

    /** Does any user have this role in this application? (e.g. "auth-server", "ADMIN") */
    @Query("""
            select count(u) > 0 from AppUser u join u.roles r
            where r.application.name = :applicationName and r.name = :roleName""")
    boolean existsWithRole(@Param("applicationName") String applicationName,
                           @Param("roleName") String roleName);
}
