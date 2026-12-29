package com.example.authserver.account;

import com.example.authserver.mfa.TotpService;
import com.example.authserver.security.ApplicationAuthorities;
import com.example.authserver.security.AuditLog;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.Application;
import com.example.authserver.user.ApplicationRepository;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Pages for the logged-in user at auth-server itself:
 *   /                 my account: profile, what I may do in each application, MFA status
 *   /account/password change my password (ends every session and token)
 *   /account/mfa      turn the authenticator app on / off
 */
@Controller
public class AccountController {

    private static final String MFA_SETUP_SECRET = AccountController.class.getName() + ".MFA_SETUP_SECRET";

    private final AppUserRepository users;
    private final ApplicationRepository applications;
    private final ApplicationAuthorities applicationAuthorities;
    private final AccountService accountService;
    private final TotpService totp;
    private final AuditLog auditLog;

    public AccountController(AppUserRepository users, ApplicationRepository applications,
                             ApplicationAuthorities applicationAuthorities, AccountService accountService,
                             TotpService totp, AuditLog auditLog) {
        this.users = users;
        this.applications = applications;
        this.applicationAuthorities = applicationAuthorities;
        this.accountService = accountService;
        this.totp = totp;
        this.auditLog = auditLog;
    }

    @GetMapping("/")
    @Transactional(readOnly = true)
    public String home(Authentication authentication, Model model) {
        AppUser user = users.findByUsername(authentication.getName()).orElseThrow();
        Map<String, Set<String>> access = new LinkedHashMap<>();
        for (Application application : applications.findAll()) {
            Set<String> authorities = applicationAuthorities.forApplication(user.getUsername(), application.getName());
            if (!authorities.isEmpty()) {
                access.put(application.getName(), authorities);
            }
        }
        model.addAttribute("user", user);
        model.addAttribute("access", access);
        return "home";
    }

    // ---------- password ----------

    @GetMapping("/account/password")
    public String passwordForm() {
        return "account-password";
    }

    @PostMapping("/account/password")
    public String changePassword(@RequestParam String currentPassword, @RequestParam String newPassword,
                                 @RequestParam String confirmPassword, Authentication authentication, Model model) {
        if (newPassword.length() < 8 || newPassword.length() > 128 || !newPassword.equals(confirmPassword)) {
            model.addAttribute("formError", "Use 8 to 128 characters, the same in both new-password fields.");
            return "account-password";
        }
        if (!accountService.changePassword(authentication.getName(), currentPassword, newPassword)) {
            model.addAttribute("formError", "The current password is wrong.");
            return "account-password";
        }
        // Every session of this user was just ended, this one too: sign in again with the new password
        return "redirect:/login?passwordChanged";
    }

    // ---------- MFA ----------

    @GetMapping("/account/mfa")
    public String mfa(Authentication authentication, HttpServletRequest request, Model model) {
        AppUser user = users.findByUsername(authentication.getName()).orElseThrow();
        model.addAttribute("enabled", user.isMfaEnabled());
        if (!user.isMfaEnabled()) {
            HttpSession session = request.getSession();
            String secret = (String) session.getAttribute(MFA_SETUP_SECRET);
            if (secret == null) {
                secret = totp.newSecret();
                session.setAttribute(MFA_SETUP_SECRET, secret);   // saved only after a correct code
            }
            model.addAttribute("secret", secret.replaceAll("(.{4})(?!$)", "$1 "));
            model.addAttribute("otpauthUri", totp.otpauthUri("auth-server", user.getUsername(), secret));
        }
        return "account-mfa";
    }

    @PostMapping("/account/mfa/enable")
    @Transactional
    public String enableMfa(@RequestParam String code, Authentication authentication, HttpServletRequest request) {
        String secret = (String) request.getSession().getAttribute(MFA_SETUP_SECRET);
        if (secret == null || !totp.verify(secret, code)) {
            return "redirect:/account/mfa?error";
        }
        users.findByUsername(authentication.getName()).orElseThrow().enableMfa(secret);
        request.getSession().removeAttribute(MFA_SETUP_SECRET);
        auditLog.event("MFA_ENABLED", authentication.getName(), null);
        return "redirect:/account/mfa?enabled";
    }

    @PostMapping("/account/mfa/disable")
    @Transactional
    public String disableMfa(@RequestParam String code, Authentication authentication) {
        AppUser user = users.findByUsername(authentication.getName()).orElseThrow();
        if (!totp.verify(user.getMfaSecret(), code)) {
            return "redirect:/account/mfa?error";
        }
        user.disableMfa();
        auditLog.event("MFA_DISABLED", authentication.getName(), null);
        return "redirect:/account/mfa?disabled";
    }
}
