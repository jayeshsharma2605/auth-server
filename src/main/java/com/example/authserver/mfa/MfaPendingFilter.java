package com.example.authserver.mfa;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Set;

/**
 * After the password, before the MFA code: the session is already "logged in" for Spring Security,
 * so this filter keeps it from being USED - every request except the code page, logout and static files
 * is sent to /login/mfa. That includes /oauth2/authorize, so no client gets a code (and no token)
 * before the second factor.
 *
 * Added to the browser filter chains in SecurityConfig, right after the security context is loaded.
 * Deliberately NOT a Spring bean (Spring Boot would also register a Filter bean for every request).
 */
public class MfaPendingFilter extends OncePerRequestFilter {

    private static final Set<String> ALLOWED = Set.of("/login/mfa", "/logout", "/login", "/error", "/favicon.ico");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        if (MfaLogin.pendingUser(request) != null && !ALLOWED.contains(path) && !path.startsWith("/css/")) {
            response.sendRedirect(request.getContextPath() + "/login/mfa");
            return;
        }
        chain.doFilter(request, response);
    }
}
