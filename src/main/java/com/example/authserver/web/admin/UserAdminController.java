package com.example.authserver.web.admin;

import com.example.authserver.security.UserRevocationService;
import com.example.authserver.security.UserRevocationService.UnknownUserException;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.Role;
import com.example.authserver.user.RoleRepository;
import com.example.authserver.security.AuditLog;
import com.example.authserver.mfa.MfaRecoveryService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.List;

/**
 * Admin API for user accounts. Needs an access token for application "auth-server"
 * (see SecurityConfig.adminApiChain) with permission user:read or user:manage.
 *
 *   GET  /api/admin/users/{username}            status of one account
 *   POST /api/admin/users/{username}/revoke     log out everywhere (tokens + sessions), account stays usable
 *   POST /api/admin/users/{username}/disable    disable + revoke
 *   POST /api/admin/users/{username}/enable
 *   POST /api/admin/users/{username}/lock       admin lock (no time limit) + revoke
 *   POST /api/admin/users/{username}/unlock     ends an admin lock and a lock after wrong passwords
 *   PUT  /api/admin/users/{username}/password   {"password": "..."}  new password + revoke
 *   POST /api/admin/users/{username}/mfa/reset  lost phone: MFA off, recovery codes deleted, revoke
 *                                               (the user signs in with the password and sets MFA up again)
 *   POST   /api/admin/users/{username}/roles                       {"application": "student-api", "role": "STUDENT"}
 *   DELETE /api/admin/users/{username}/roles/{application}/{role}
 *
 * Role changes take effect in the NEXT token (at the latest after the access token expires);
 * revoke the user to make a removed role stop working at once.
 */
@RestController
@RequestMapping("/api/admin/users/{username}")
public class UserAdminController {

    private final AppUserRepository appUserRepository;
    private final RoleRepository roleRepository;
    private final UserRevocationService revocationService;
    private final AuditLog auditLog;
    private final AdminCaller caller;
    private final MfaRecoveryService recoveryCodes;

    public UserAdminController(AppUserRepository appUserRepository, RoleRepository roleRepository,
                               UserRevocationService revocationService, AuditLog auditLog, AdminCaller caller,
                               MfaRecoveryService recoveryCodes) {
        this.appUserRepository = appUserRepository;
        this.roleRepository = roleRepository;
        this.revocationService = revocationService;
        this.auditLog = auditLog;
        this.caller = caller;
        this.recoveryCodes = recoveryCodes;
    }

    public record UserStatusResponse(String username, String email, boolean emailVerified, boolean enabled,
                                     boolean lockedByAdmin, Instant lockedUntil, int failedLoginAttempts,
                                     int tokenVersion, boolean mfaEnabled, List<String> roles) {
        static UserStatusResponse of(AppUser user) {
            List<String> roles = user.getRoles().stream()
                    .map(role -> (role.isGlobal() ? "*" : role.getApplication().getName()) + ":" + role.getName())
                    .sorted()
                    .toList();
            return new UserStatusResponse(user.getUsername(), user.getEmail(), user.isEmailVerified(),
                    user.isEnabled(), !user.isAccountNonLocked(), user.getLockedUntil(),
                    user.getFailedLoginAttempts(), user.getTokenVersion(), user.isMfaEnabled(), roles);
        }
    }

    public record RoleAssignmentRequest(@NotBlank String application, @NotBlank String role) {
    }

    public record PasswordRequest(@NotBlank @Size(min = 8, max = 128) String password) {
    }

    @GetMapping
    @PreAuthorize("hasAuthority('user:read') or hasAuthority('user:manage')")
    @Transactional(readOnly = true)
    public UserStatusResponse status(@PathVariable String username) {
        return UserStatusResponse.of(user(username));
    }

    @PostMapping("/revoke")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse revoke(@PathVariable String username) {
        caller.checkMayChange(user(username));
        revocationService.revokeAll(username);
        auditLog.event("USER_REVOKE", username, null);
        return status(username);
    }

    @PostMapping("/disable")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse disable(@PathVariable String username) {
        caller.checkMayChange(user(username));
        revocationService.disable(username);
        auditLog.event("USER_DISABLE", username, null);
        return status(username);
    }

    @PostMapping("/enable")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse enable(@PathVariable String username) {
        caller.checkMayChange(user(username));
        revocationService.enable(username);
        auditLog.event("USER_ENABLE", username, null);
        return status(username);
    }

    @PostMapping("/lock")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse lock(@PathVariable String username) {
        caller.checkMayChange(user(username));
        revocationService.lock(username);
        auditLog.event("USER_LOCK", username, null);
        return status(username);
    }

    @PostMapping("/unlock")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse unlock(@PathVariable String username) {
        caller.checkMayChange(user(username));
        revocationService.unlock(username);
        auditLog.event("USER_UNLOCK", username, null);
        return status(username);
    }

    @PutMapping("/password")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse changePassword(@PathVariable String username,
                                             @Valid @RequestBody PasswordRequest request) {
        caller.checkMayChange(user(username));
        revocationService.changePassword(username, request.password());
        auditLog.event("USER_PASSWORD_SET", username, null);
        return status(username);
    }

    @PostMapping("/mfa/reset")
    @PreAuthorize("hasAuthority('user:manage')")
    @Transactional
    public UserStatusResponse resetMfa(@PathVariable String username) {
        AppUser user = user(username);
        caller.checkMayChange(user);
        user.disableMfa();
        recoveryCodes.deleteAll(user);
        revocationService.revokeAll(username);
        auditLog.event("USER_MFA_RESET", username, null);
        return UserStatusResponse.of(user);
    }

    @PostMapping("/roles")
    @PreAuthorize("hasAuthority('user:manage')")
    @Transactional
    public UserStatusResponse addRole(@PathVariable String username, @Valid @RequestBody RoleAssignmentRequest request) {
        AppUser user = user(username);
        caller.checkMayChange(user);
        caller.checkMayAssign(request.application());
        user.addRole(role(request.application(), request.role()));
        auditLog.event("USER_ROLE_ADDED", username, request.application() + ":" + request.role());
        return UserStatusResponse.of(user);
    }

    @DeleteMapping("/roles/{application}/{role}")
    @PreAuthorize("hasAuthority('user:manage')")
    @Transactional
    public UserStatusResponse removeRole(@PathVariable String username, @PathVariable String application,
                                         @PathVariable String role) {
        AppUser user = user(username);
        caller.checkMayChange(user);
        caller.checkMayAssign(application);
        user.removeRole(role(application, role));
        auditLog.event("USER_ROLE_REMOVED", username, application + ":" + role);
        return UserStatusResponse.of(user);
    }

    private AppUser user(String username) {
        return appUserRepository.findByUsername(username).orElseThrow(() -> new UnknownUserException(username));
    }

    private Role role(String application, String role) {
        return roleRepository.findByApplicationNameAndName(application, role)
                .orElseThrow(() -> new NotFoundException("No role '" + role + "' in application '" + application + "'"));
    }
}
