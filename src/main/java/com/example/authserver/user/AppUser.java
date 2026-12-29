package com.example.authserver.user;

import jakarta.persistence.*;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashSet;
import java.util.Set;

/**
 * A person who can log in (table app_user). Identity only: nothing here belongs to one application.
 * Roles and direct permissions can come from many applications; which of them go into a token is
 * decided per application (see ApplicationAuthorities).
 */
@Entity
@Table(name = "app_user")
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // Becomes the token's "sub": applications link their own data to this value
    @Column(nullable = false, unique = true, length = 100)
    private String username;

    // Always a BCrypt hash, never the plain password
    @Column(nullable = false)
    private String password;

    // Standard OpenID Connect profile data ("email" and "profile" scopes)
    @Column(unique = true)
    private String email;

    @Column(nullable = false)
    private boolean emailVerified = false;

    @Column(length = 100)
    private String givenName;

    @Column(length = 100)
    private String familyName;

    // EAGER: roles and their permissions are needed when a token is issued
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_role",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "role_id"))
    private Set<Role> roles = new HashSet<>();

    // Extra permissions for this user only, on top of the roles
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "user_permission",
            joinColumns = @JoinColumn(name = "user_id"),
            inverseJoinColumns = @JoinColumn(name = "permission_id"))
    private Set<Permission> permissions = new HashSet<>();

    // Account status flags checked by Spring Security at login (all true = normal, active account)
    @Column(nullable = false)
    private boolean accountNonExpired = true;

    @Column(nullable = false)
    private boolean accountNonLocked = true;

    @Column(nullable = false)
    private boolean credentialsNonExpired = true;

    @Column(nullable = false)
    private boolean enabled = true;

    // Copied into every access token as claim "ver". Increasing it makes all of this
    // user's existing access tokens invalid at once, in every application.
    @Column(name = "token_version", nullable = false)
    private int tokenVersion = 0;

    // Brute-force protection (LoginAttemptService): wrong passwords in a row, and the end of a temporary lock
    @Column(name = "failed_login_attempts", nullable = false)
    private int failedLoginAttempts = 0;

    @Column(name = "locked_until")
    private Instant lockedUntil;

    // Multi-factor authentication with an authenticator app (TOTP); secret is Base32
    @Column(name = "mfa_secret", length = 64)
    private String mfaSecret;

    @Column(name = "mfa_enabled", nullable = false)
    private boolean mfaEnabled = false;

    @Column(nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    protected AppUser() {
        // required by JPA
    }

    public AppUser(String username, String passwordHash) {
        this.username = username;
        this.password = passwordHash;
    }

    public Long getId() { return id; }
    public String getUsername() { return username; }

    public String getPassword() { return password; }
    public void setPassword(String passwordHash) { this.password = passwordHash; }

    public String getEmail() { return email; }
    public void setEmail(String email) { this.email = email; }

    public boolean isEmailVerified() { return emailVerified; }
    public void setEmailVerified(boolean emailVerified) { this.emailVerified = emailVerified; }

    public String getGivenName() { return givenName; }
    public void setGivenName(String givenName) { this.givenName = givenName; }

    public String getFamilyName() { return familyName; }
    public void setFamilyName(String familyName) { this.familyName = familyName; }

    public Set<Role> getRoles() { return roles; }
    public void addRole(Role role) { this.roles.add(role); }
    public void removeRole(Role role) { this.roles.remove(role); }

    public Set<Permission> getPermissions() { return permissions; }
    public void addPermission(Permission permission) { this.permissions.add(permission); }

    public boolean isAccountNonExpired() { return accountNonExpired; }
    public boolean isAccountNonLocked() { return accountNonLocked; }
    public void setAccountNonLocked(boolean accountNonLocked) { this.accountNonLocked = accountNonLocked; }
    public boolean isCredentialsNonExpired() { return credentialsNonExpired; }

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public int getTokenVersion() { return tokenVersion; }
    public void incrementTokenVersion() { this.tokenVersion++; }

    public int getFailedLoginAttempts() { return failedLoginAttempts; }
    public Instant getLockedUntil() { return lockedUntil; }

    /** A wrong password: count it; returns the new count. */
    public int recordFailedLogin() { return ++failedLoginAttempts; }

    /** Too many wrong passwords: no login until the given time; the count starts again. */
    public void lockUntil(Instant until) {
        this.lockedUntil = until;
        this.failedLoginAttempts = 0;
    }

    /** A correct password, or an admin unlock: forget earlier failures and any temporary lock. */
    public void clearFailedLogins() {
        this.failedLoginAttempts = 0;
        this.lockedUntil = null;
    }

    /** Locked right now, either by an admin or temporarily after too many wrong passwords? */
    public boolean isLockedAt(Instant now) {
        return !accountNonLocked || (lockedUntil != null && lockedUntil.isAfter(now));
    }

    public String getMfaSecret() { return mfaSecret; }
    public boolean isMfaEnabled() { return mfaEnabled; }

    public void enableMfa(String secret) {
        this.mfaSecret = secret;
        this.mfaEnabled = true;
    }

    public void disableMfa() {
        this.mfaSecret = null;
        this.mfaEnabled = false;
    }

    public LocalDateTime getCreatedAt() { return createdAt; }
}
