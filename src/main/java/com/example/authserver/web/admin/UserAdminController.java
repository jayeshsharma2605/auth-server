package com.example.authserver.web.admin;

import com.example.authserver.security.UserRevocationService;
import com.example.authserver.security.UserRevocationService.UnknownUserException;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.util.Map;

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
 */
@RestController
@RequestMapping("/api/admin/users/{username}")
public class UserAdminController {

    private final AppUserRepository appUserRepository;
    private final UserRevocationService revocationService;

    public UserAdminController(AppUserRepository appUserRepository, UserRevocationService revocationService) {
        this.appUserRepository = appUserRepository;
        this.revocationService = revocationService;
    }

    public record UserStatusResponse(String username, boolean enabled, boolean lockedByAdmin,
                                     Instant lockedUntil, int failedLoginAttempts, int tokenVersion) {
        static UserStatusResponse of(AppUser user) {
            return new UserStatusResponse(user.getUsername(), user.isEnabled(), !user.isAccountNonLocked(),
                    user.getLockedUntil(), user.getFailedLoginAttempts(), user.getTokenVersion());
        }
    }

    public record PasswordRequest(@NotBlank @Size(min = 8, max = 128) String password) {
    }

    @GetMapping
    @PreAuthorize("hasAuthority('user:read') or hasAuthority('user:manage')")
    @Transactional(readOnly = true)
    public UserStatusResponse status(@PathVariable String username) {
        return UserStatusResponse.of(appUserRepository.findByUsername(username)
                .orElseThrow(() -> new UnknownUserException(username)));
    }

    @PostMapping("/revoke")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse revoke(@PathVariable String username) {
        revocationService.revokeAll(username);
        return status(username);
    }

    @PostMapping("/disable")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse disable(@PathVariable String username) {
        revocationService.disable(username);
        return status(username);
    }

    @PostMapping("/enable")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse enable(@PathVariable String username) {
        revocationService.enable(username);
        return status(username);
    }

    @PostMapping("/lock")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse lock(@PathVariable String username) {
        revocationService.lock(username);
        return status(username);
    }

    @PostMapping("/unlock")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse unlock(@PathVariable String username) {
        revocationService.unlock(username);
        return status(username);
    }

    @PutMapping("/password")
    @PreAuthorize("hasAuthority('user:manage')")
    public UserStatusResponse changePassword(@PathVariable String username,
                                             @Valid @RequestBody PasswordRequest request) {
        revocationService.changePassword(username, request.password());
        return status(username);
    }

    @ExceptionHandler(UnknownUserException.class)
    public ResponseEntity<Map<String, String>> unknownUser(UnknownUserException e) {
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", e.getMessage()));
    }
}
