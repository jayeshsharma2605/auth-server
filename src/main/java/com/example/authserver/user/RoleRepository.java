package com.example.authserver.user;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface RoleRepository extends JpaRepository<Role, Long> {

    /** A role of one application, e.g. ("student-api", "STUDENT"). */
    Optional<Role> findByApplicationNameAndName(String applicationName, String name);

    List<Role> findByApplicationNameOrderByName(String applicationName);
}
