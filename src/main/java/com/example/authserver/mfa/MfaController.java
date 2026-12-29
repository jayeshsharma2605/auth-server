package com.example.authserver.mfa;

import com.example.authserver.security.AuditLog;
import com.example.authserver.security.LoginAttemptService;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.logout.SecurityContextLogoutHandler;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Second login step: the 6-digit code from the authenticator app, or ONE of the user's recovery codes
 * (phone lost). A used recovery code never works again.
 * A wrong code counts like a wrong password (LoginAttemptService); at the limit the account is locked
 * and this half-finished login is ended.
 */
@Controller
public class MfaController {

    private final AppUserRepository users;
    private final TotpService totp;
    private final LoginAttemptService loginAttempts;
    private final MfaRecoveryService recoveryCodes;
    private final AuditLog auditLog;
    private final RequestCache requestCache = new HttpSessionRequestCache();

    public MfaController(AppUserRepository users, TotpService totp, LoginAttemptService loginAttempts,
                         MfaRecoveryService recoveryCodes, AuditLog auditLog) {
        this.users = users;
        this.totp = totp;
        this.loginAttempts = loginAttempts;
        this.recoveryCodes = recoveryCodes;
        this.auditLog = auditLog;
    }

    @GetMapping("/login/mfa")
    public String form(HttpServletRequest request) {
        return MfaLogin.pendingUser(request) == null ? "redirect:/" : "mfa";
    }

    @PostMapping("/login/mfa")
    public String verify(@RequestParam String code, HttpServletRequest request, HttpServletResponse response,
                         Authentication authentication) {
        String username = MfaLogin.pendingUser(request);
        if (username == null) {
            return "redirect:/";
        }
        AppUser user = users.findByUsername(username).orElse(null);
        String secret = user == null ? null : user.getMfaSecret();
        boolean recovered = false;
        if (user != null && !totp.verify(secret, code) && MfaRecoveryService.looksLikeRecoveryCode(code)) {
            recovered = recoveryCodes.redeem(user, code);
            if (recovered) {
                auditLog.event("MFA_RECOVERY_CODE_USED", "-", username, recoveryCodes.remaining(user) + " left");
            }
        }
        if (recovered || totp.verify(secret, code)) {
            MfaLogin.complete(request);
            loginAttempts.mfaSucceeded(username);
            SavedRequest saved = requestCache.getRequest(request, response);
            requestCache.removeRequest(request, response);
            return "redirect:" + (saved != null ? saved.getRedirectUrl() : "/");
        }
        if (loginAttempts.recordFailure(username, "MFA code")) {
            new SecurityContextLogoutHandler().logout(request, response, authentication);
            return "redirect:/login?locked";
        }
        return "redirect:/login/mfa?error";
    }
}
