package com.example.authserver.web.admin;

import com.example.authserver.security.AuditLog;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.web.admin.UserAdminController.UserStatusResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.List;

/**
 *   GET  /api/admin/users     all accounts (status, roles)                       user:read or user:manage
 *   POST /api/admin/users     create an account (no roles yet: add them with     user:manage
 *                             POST /api/admin/users/{username}/roles)
 */
@RestController
@RequestMapping("/api/admin/users")
public class UsersAdminController {

    private final AppUserRepository appUserRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditLog auditLog;

    public UsersAdminController(AppUserRepository appUserRepository, PasswordEncoder passwordEncoder, AuditLog auditLog) {
        this.appUserRepository = appUserRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditLog = auditLog;
    }

    public record CreateUserRequest(
            @NotBlank @Size(max = 100) @Pattern(regexp = "[A-Za-z0-9._@-]+", message = "may only contain letters, digits and . _ @ -")
            String username,
            @NotBlank @Size(min = 8, max = 128) String password,
            @Email @Size(max = 255) String email,
            Boolean emailVerified,                    // optional: missing = false
            @Size(max = 100) String givenName,
            @Size(max = 100) String familyName) {
    }

    @GetMapping
    @PreAuthorize("hasAuthority('user:read') or hasAuthority('user:manage')")
    @Transactional(readOnly = true)
    public List<UserStatusResponse> list() {
        return appUserRepository.findAllByOrderByUsername().stream().map(UserStatusResponse::of).toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @PreAuthorize("hasAuthority('user:manage')")
    @Transactional
    public UserStatusResponse create(@Valid @RequestBody CreateUserRequest request) {
        if (appUserRepository.existsByUsername(request.username())) {
            throw new IllegalStateException("Username '" + request.username() + "' is taken");
        }
        if (request.email() != null && appUserRepository.existsByEmailIgnoreCase(request.email())) {
            throw new IllegalStateException("Email is already used by another account");
        }
        AppUser user = new AppUser(request.username(), passwordEncoder.encode(request.password()));
        user.setEmail(request.email());
        user.setEmailVerified(Boolean.TRUE.equals(request.emailVerified()));
        user.setGivenName(request.givenName());
        user.setFamilyName(request.familyName());
        appUserRepository.save(user);
        auditLog.event("USER_CREATED", user.getUsername(), null);
        return UserStatusResponse.of(user);
    }
}
