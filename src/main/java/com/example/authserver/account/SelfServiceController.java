package com.example.authserver.account;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.validation.BindingResult;
import org.springframework.web.bind.annotation.*;

/** Pages for people who are NOT logged in: sign up, confirm email, forgot / reset password. */
@Controller
public class SelfServiceController {

    private final AccountService accountService;
    private final boolean registrationEnabled;

    public SelfServiceController(AccountService accountService,
                                 @Value("${app.self-service.registration-enabled:true}") boolean registrationEnabled) {
        this.accountService = accountService;
        this.registrationEnabled = registrationEnabled;
    }

    public static class RegistrationForm {
        @NotBlank @Size(min = 3, max = 100)
        @Pattern(regexp = "[A-Za-z0-9._-]+", message = "letters, digits and . _ - only")
        private String username;
        @NotBlank @Email @Size(max = 255)
        private String email;
        @NotBlank @Size(min = 8, max = 128, message = "at least 8 characters")
        private String password;
        private String confirmPassword;
        @Size(max = 100) private String givenName;
        @Size(max = 100) private String familyName;

        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getConfirmPassword() { return confirmPassword; }
        public void setConfirmPassword(String confirmPassword) { this.confirmPassword = confirmPassword; }
        public String getGivenName() { return givenName; }
        public void setGivenName(String givenName) { this.givenName = givenName; }
        public String getFamilyName() { return familyName; }
        public void setFamilyName(String familyName) { this.familyName = familyName; }
    }

    // ---------- sign up ----------

    @GetMapping("/register")
    public String registerForm(Model model) {
        if (!registrationEnabled) {
            return message(model, "Sign-up is closed", "Ask an administrator for an account.");
        }
        model.addAttribute("form", new RegistrationForm());
        return "register";
    }

    @PostMapping("/register")
    public String register(@Valid @ModelAttribute("form") RegistrationForm form, BindingResult errors, Model model) {
        if (!registrationEnabled) {
            return message(model, "Sign-up is closed", "Ask an administrator for an account.");
        }
        if (form.getPassword() != null && !form.getPassword().equals(form.getConfirmPassword())) {
            errors.rejectValue("confirmPassword", "mismatch", "the passwords do not match");
        }
        if (errors.hasErrors()) {
            return "register";
        }
        try {
            accountService.register(new AccountService.Registration(form.getUsername(), form.getEmail(),
                    form.getPassword(), form.getGivenName(), form.getFamilyName()));
        } catch (IllegalStateException e) {
            model.addAttribute("formError", e.getMessage());
            return "register";
        }
        return message(model, "Check your email",
                "We sent a link to " + form.getEmail() + ". Open it to activate your account, then sign in.");
    }

    @GetMapping("/verify-email")
    public String verifyEmail(@RequestParam(required = false) String token, Model model) {
        return accountService.verifyEmail(token)
                ? message(model, "Email confirmed", "Your account is active. You can sign in now.")
                : message(model, "Link not valid", "This link was already used or has expired.");
    }

    // ---------- forgot / reset password ----------

    @GetMapping("/forgot-password")
    public String forgotForm() {
        return "forgot-password";
    }

    @PostMapping("/forgot-password")
    public String forgot(@RequestParam String email, Model model) {
        accountService.requestPasswordReset(email.trim());
        // Same answer whether the address exists or not: nobody learns who has an account
        return message(model, "Check your email",
                "If an active account uses " + email.trim() + ", we sent it a link to set a new password.");
    }

    @GetMapping("/reset-password")
    public String resetForm(@RequestParam(required = false) String token, Model model) {
        if (!accountService.isResetLinkValid(token)) {
            return message(model, "Link not valid", "This link was already used or has expired. Ask for a new one.");
        }
        model.addAttribute("token", token);
        return "reset-password";
    }

    @PostMapping("/reset-password")
    public String reset(@RequestParam String token, @RequestParam String password,
                        @RequestParam String confirmPassword, Model model) {
        if (password.length() < 8 || password.length() > 128 || !password.equals(confirmPassword)) {
            model.addAttribute("token", token);
            model.addAttribute("formError", "Use 8 to 128 characters, the same in both fields.");
            return "reset-password";
        }
        return accountService.resetPassword(token, password)
                ? message(model, "Password changed", "Sign in with your new password. All other sessions were ended.")
                : message(model, "Link not valid", "This link was already used or has expired. Ask for a new one.");
    }

    static String message(Model model, String title, String text) {
        model.addAttribute("title", title);
        model.addAttribute("text", text);
        return "message";
    }
}
