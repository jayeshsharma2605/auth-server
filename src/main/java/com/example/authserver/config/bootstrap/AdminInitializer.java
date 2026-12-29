package com.example.authserver.config.bootstrap;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.RoleNames;
import com.example.authserver.user.RoleRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.CommandLineRunner;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;

/**
 * Runs at startup, after Flyway. Creates the FIRST admin of auth-server itself (role ADMIN in the
 * "auth-server" application), but only if nobody has that role yet.
 * Password: APP_ADMIN_PASSWORD (or app.bootstrap.admin.password in local.properties);
 * if neither is set, a random one is generated and printed ONCE in the log.
 * Nothing is hard-coded, so a real deployment never starts with a known password.
 */
@Component
@Order(1)
public class AdminInitializer implements CommandLineRunner {

    private static final Logger log = LoggerFactory.getLogger(AdminInitializer.class);
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

    private final AppUserRepository appUserRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final String username;
    private final String configuredPassword;
    private final boolean resetPassword;

    public AdminInitializer(AppUserRepository appUserRepository,
                            RoleRepository roleRepository,
                            PasswordEncoder passwordEncoder,
                            @Value("${app.bootstrap.admin.username:admin}") String username,
                            @Value("${app.bootstrap.admin.password:}") String configuredPassword,
                            @Value("${app.bootstrap.admin.reset-password:false}") boolean resetPassword) {
        this.appUserRepository = appUserRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.username = username;
        this.configuredPassword = configuredPassword;
        this.resetPassword = resetPassword;
    }

    @Override
    @Transactional
    public void run(String... args) {
        if (appUserRepository.existsWithRole(RoleNames.AUTH_SERVER_APPLICATION, RoleNames.ADMIN)) {
            if (resetPassword) {
                resetAdminPassword();
            }
            return;                                  // normal case after the first start
        }
        if (appUserRepository.existsByUsername(username)) {
            log.warn("No admin exists, but user '{}' exists without the ADMIN role - not changing it.", username);
            return;
        }

        boolean generated = configuredPassword == null || configuredPassword.isBlank();
        String password = generated ? randomPassword(16) : configuredPassword;

        AppUser admin = new AppUser(username, passwordEncoder.encode(password));
        admin.addRole(roleRepository
                .findByApplicationNameAndName(RoleNames.AUTH_SERVER_APPLICATION, RoleNames.ADMIN)
                .orElseThrow());
        appUserRepository.save(admin);

        if (generated) {
            log.warn("""

                    ==========================================================
                     First admin created:  username = {}   password = {}
                     Shown only once. Store it now, or set APP_ADMIN_PASSWORD.
                    ==========================================================""", username, password);
        } else {
            log.info("First admin '{}' created from configuration", username);
        }
    }

    /**
     * Lost admin password: set app.bootstrap.admin.password (local.properties or APP_ADMIN_PASSWORD)
     * AND app.bootstrap.admin.reset-password=true, restart once, then REMOVE reset-password again.
     * Also unlocks the account and ends all its old tokens.
     */
    private void resetAdminPassword() {
        if (configuredPassword == null || configuredPassword.isBlank()) {
            log.warn("app.bootstrap.admin.reset-password=true but app.bootstrap.admin.password is empty - nothing changed");
            return;
        }
        appUserRepository.findByUsername(username).ifPresentOrElse(admin -> {
            admin.setPassword(passwordEncoder.encode(configuredPassword));
            admin.setAccountNonLocked(true);
            admin.clearFailedLogins();
            admin.incrementTokenVersion();
            log.warn("Admin '{}': password RESET from configuration. Remove app.bootstrap.admin.reset-password now.",
                    username);
        }, () -> log.warn("app.bootstrap.admin.reset-password=true but there is no user '{}'", username));
    }

    private static String randomPassword(int length) {
        SecureRandom random = new SecureRandom();
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
        }
        return sb.toString();
    }
}
