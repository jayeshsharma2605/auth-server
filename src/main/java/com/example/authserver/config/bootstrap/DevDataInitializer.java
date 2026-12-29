package com.example.authserver.config.bootstrap;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.Role;
import com.example.authserver.user.RoleRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.context.annotation.Profile;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

/**
 * DEV ONLY ("dev" profile): demo users for the student-api application registered by
 * db/dev-seed/R__dev_student_api.sql. Runs after AdminInitializer (@Order 2), and creates each
 * user only if it does not exist yet. Never active in production.
 *
 *   admin     -> also ADMIN in student-api (in addition to ADMIN of auth-server)
 *   trainee1  -> ADMINTRAINEE in student-api
 *   student1  -> STUDENT in student-api
 */
@Component
@Profile("dev")
@Order(2)
public class DevDataInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(DevDataInitializer.class);
    private static final String STUDENT_API = "student-api";

    private final AppUserRepository appUserRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final String demoPassword;
    private final String adminUsername;

    public DevDataInitializer(AppUserRepository appUserRepository,
                              RoleRepository roleRepository,
                              PasswordEncoder passwordEncoder,
                              @Value("${app.dev.demo-password}") String demoPassword,
                              @Value("${app.bootstrap.admin.username:admin}") String adminUsername) {
        this.appUserRepository = appUserRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.demoPassword = demoPassword;
        this.adminUsername = adminUsername;
    }

    @Override
    @Transactional
    public void run(String... args) {
        // The bootstrap admin may also administer student-api in dev
        appUserRepository.findByUsername(adminUsername).ifPresent(admin -> {
            Role studentApiAdmin = role("ADMIN");
            if (!admin.getRoles().contains(studentApiAdmin)) {
                admin.addRole(studentApiAdmin);
                log.info("Dev: gave '{}' the ADMIN role in {}", adminUsername, STUDENT_API);
            }
        });

        createDemoUser("trainee1", "trainee1@example.com", "Tara", "Trainee", "ADMINTRAINEE");
        createDemoUser("student1", "student1@example.com", "Sam", "Student", "STUDENT");
    }

    private void createDemoUser(String username, String email, String givenName, String familyName, String roleName) {
        if (appUserRepository.existsByUsername(username)) {
            return;
        }
        AppUser user = new AppUser(username, passwordEncoder.encode(demoPassword));
        user.setEmail(email);
        user.setEmailVerified(true);
        user.setGivenName(givenName);
        user.setFamilyName(familyName);
        user.addRole(role(roleName));
        appUserRepository.save(user);
        log.info("Dev: created demo user '{}' ({} in {})", username, roleName, STUDENT_API);
    }

    private Role role(String name) {
        return roleRepository.findByApplicationNameAndName(STUDENT_API, name)
                .orElseThrow(() -> new IllegalStateException(
                        "Role " + name + " of " + STUDENT_API + " missing - is db/dev-seed on the Flyway path?"));
    }
}
