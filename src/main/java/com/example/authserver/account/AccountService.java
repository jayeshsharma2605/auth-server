package com.example.authserver.account;

import com.example.authserver.mail.EmailSender;
import com.example.authserver.security.AuditLog;
import com.example.authserver.security.UserRevocationService;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;

/**
 * Self-service for people WITHOUT an admin: sign up, confirm the email address, reset a forgotten
 * password, change the password.
 *
 *   sign up          account created DISABLED + email with a verification link (24 h)
 *   verify email     link clicked -> email_verified, account enabled: the user can log in
 *   forgot password  email with a reset link (30 min); the page never tells whether the address exists
 *   reset / change   new password + revoke everything (all sessions and tokens end)
 *
 * Self-registered users get NO roles: an admin grants them access to applications.
 */
@Service
public class AccountService {

    private final AppUserRepository users;
    private final UserTokenService tokens;
    private final EmailSender emailSender;
    private final PasswordEncoder passwordEncoder;
    private final UserRevocationService revocationService;
    private final AuditLog auditLog;
    private final String baseUrl;

    public AccountService(AppUserRepository users, UserTokenService tokens, EmailSender emailSender,
                          PasswordEncoder passwordEncoder, UserRevocationService revocationService,
                          AuditLog auditLog, @Value("${app.auth-server.issuer}") String baseUrl) {
        this.users = users;
        this.tokens = tokens;
        this.emailSender = emailSender;
        this.passwordEncoder = passwordEncoder;
        this.revocationService = revocationService;
        this.auditLog = auditLog;
        this.baseUrl = baseUrl;
    }

    public record Registration(String username, String email, String password, String givenName, String familyName) {
    }

    /** Throws IllegalStateException with a message for the form when the username or email is taken. */
    @Transactional
    public void register(Registration registration) {
        if (users.existsByUsername(registration.username())) {
            throw new IllegalStateException("This username is taken");
        }
        if (users.existsByEmailIgnoreCase(registration.email())) {
            throw new IllegalStateException("An account with this email already exists - use \"Forgot password\"");
        }
        AppUser user = new AppUser(registration.username(), passwordEncoder.encode(registration.password()));
        user.setEmail(registration.email());
        user.setGivenName(registration.givenName());
        user.setFamilyName(registration.familyName());
        user.setEnabled(false);                                  // until the email address is confirmed
        users.save(user);

        String token = tokens.create(user, UserToken.Purpose.VERIFY_EMAIL, Duration.ofHours(24));
        emailSender.send(user.getEmail(), "Confirm your email address",
                "Hello " + user.getUsername() + ",\n\nconfirm your email address to activate your account:\n"
                        + baseUrl + "/verify-email?token=" + token + "\n\nThe link works once, for 24 hours.");
        auditLog.event("USER_REGISTERED", "-", user.getUsername(), null);
    }

    /** True if the link was valid: the account is now active. */
    @Transactional
    public boolean verifyEmail(String token) {
        return tokens.redeem(token, UserToken.Purpose.VERIFY_EMAIL).map(user -> {
            user.setEmailVerified(true);
            user.setEnabled(true);
            auditLog.event("EMAIL_VERIFIED", "-", user.getUsername(), null);
            return true;
        }).orElse(false);
    }

    /** Sends a reset link if an ACTIVE account has this email. Silent otherwise (no account enumeration). */
    @Transactional
    public void requestPasswordReset(String email) {
        users.findByEmailIgnoreCase(email).filter(AppUser::isEnabled).ifPresent(user -> {
            String token = tokens.create(user, UserToken.Purpose.RESET_PASSWORD, Duration.ofMinutes(30));
            emailSender.send(user.getEmail(), "Reset your password",
                    "Hello " + user.getUsername() + ",\n\nset a new password here:\n"
                            + baseUrl + "/reset-password?token=" + token
                            + "\n\nThe link works once, for 30 minutes. If you did not ask for this, ignore this email.");
            auditLog.event("PASSWORD_RESET_REQUESTED", "-", user.getUsername(), null);
        });
    }

    public boolean isResetLinkValid(String token) {
        return tokens.isValid(token, UserToken.Purpose.RESET_PASSWORD);
    }

    /** True if the link was valid. Also ends a temporary lock after wrong passwords. */
    @Transactional
    public boolean resetPassword(String token, String newPassword) {
        return tokens.redeem(token, UserToken.Purpose.RESET_PASSWORD).map(user -> {
            user.clearFailedLogins();
            revocationService.changePassword(user.getUsername(), newPassword);
            auditLog.event("PASSWORD_RESET", "-", user.getUsername(), null);
            return true;
        }).orElse(false);
    }

    /** False if the current password is wrong. Ends every session and token, this one too. */
    @Transactional
    public boolean changePassword(String username, String currentPassword, String newPassword) {
        AppUser user = users.findByUsername(username).orElseThrow();
        if (!passwordEncoder.matches(currentPassword, user.getPassword())) {
            auditLog.event("PASSWORD_CHANGE_FAILED", username, username, "wrong current password");
            return false;
        }
        revocationService.changePassword(username, newPassword);
        auditLog.event("PASSWORD_CHANGED", username, username, null);
        return true;
    }
}
