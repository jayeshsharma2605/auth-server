package com.example.authserver.web;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * auth-server's own login page (templates/login.html). Spring Security still checks the password
 * (POST /login); this only shows the form and the outcome of the last attempt:
 *   ?error   wrong username or password        ?locked    too many failures / locked by an admin
 *   ?disabled  account not active (email not confirmed, or disabled)
 *   ?logout  logged out                        ?expired   session ended (password changed, revoked)
 */
@Controller
public class LoginController {

    private final boolean registrationEnabled;

    public LoginController(@Value("${app.self-service.registration-enabled:true}") boolean registrationEnabled) {
        this.registrationEnabled = registrationEnabled;
    }

    @GetMapping("/login")
    public String login(Model model) {
        model.addAttribute("registrationEnabled", registrationEnabled);
        return "login";
    }
}
