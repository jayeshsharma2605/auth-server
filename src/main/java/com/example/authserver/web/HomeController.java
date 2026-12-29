package com.example.authserver.web;

import com.example.authserver.security.ApplicationAuthorities;
import com.example.authserver.user.Application;
import com.example.authserver.user.ApplicationRepository;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;

/**
 * Temporary check page: after logging in at /login you land on "/".
 * It shows the login session's authorities (auth-server's own) and, per registered application,
 * what a token for that application would carry. Replaced by a real page later.
 */
@RestController
public class HomeController {

    private final ApplicationRepository applicationRepository;
    private final ApplicationAuthorities applicationAuthorities;

    public HomeController(ApplicationRepository applicationRepository, ApplicationAuthorities applicationAuthorities) {
        this.applicationRepository = applicationRepository;
        this.applicationAuthorities = applicationAuthorities;
    }

    @GetMapping("/")
    public Map<String, Object> home(Authentication authentication) {
        Map<String, Set<String>> perApplication = new LinkedHashMap<>();
        for (Application application : applicationRepository.findAll()) {
            perApplication.put(application.getName(),
                    applicationAuthorities.forApplication(authentication.getName(), application.getName()));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("message", "You are signed in to auth-server");
        body.put("username", authentication.getName());
        body.put("sessionAuthorities", authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority).sorted().toList());
        body.put("authoritiesPerApplication", perApplication);
        return body;
    }
}
