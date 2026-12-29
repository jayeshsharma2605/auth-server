package com.example.authserver.user;

import org.springframework.data.jpa.repository.JpaRepository;

import java.util.List;
import java.util.Optional;

public interface PermissionRepository extends JpaRepository<Permission, Long> {

    Optional<Permission> findByApplicationNameAndName(String applicationName, String name);

    List<Permission> findByApplicationNameOrderByName(String applicationName);
}
