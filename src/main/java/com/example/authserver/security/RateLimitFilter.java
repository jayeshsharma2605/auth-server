package com.example.authserver.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Clock;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Per-IP rate limit for the endpoints attackers hammer: password and code checks, sign-up, reset emails,
 * the token endpoint. At most requests-per-minute POSTs per client IP per minute (fixed one-minute window);
 * above that: 429 Too Many Requests with Retry-After.
 *
 * This complements the per-ACCOUNT lockout (LoginAttemptService): the lockout stops guessing one user's
 * password, this stops one machine from trying many usernames (password spraying) or flooding sign-ups.
 *
 * In memory, per instance. Behind a proxy the client IP comes from X-Forwarded-For only when
 * server.forward-headers-strategy is set (prod profile), so it cannot be faked otherwise.
 */
public class RateLimitFilter extends OncePerRequestFilter {

    static final Set<String> LIMITED_PATHS = Set.of(
            "/login", "/login/mfa", "/register", "/forgot-password", "/reset-password", "/oauth2/token");

    private record Window(long minute, AtomicInteger count) {
    }

    private final int requestsPerMinute;
    private final Clock clock;
    private final Map<String, Window> windows = new ConcurrentHashMap<>();

    public RateLimitFilter(int requestsPerMinute, Clock clock) {
        this.requestsPerMinute = requestsPerMinute;
        this.clock = clock;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        String path = request.getRequestURI().substring(request.getContextPath().length());
        return !"POST".equals(request.getMethod()) || !LIMITED_PATHS.contains(path);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        long minute = clock.millis() / 60_000;
        String ip = request.getRemoteAddr();
        Window window = windows.compute(ip, (key, current) ->
                current == null || current.minute() != minute ? new Window(minute, new AtomicInteger()) : current);
        if (window.count().incrementAndGet() > requestsPerMinute) {
            response.setStatus(429);
            response.setHeader("Retry-After", String.valueOf(60 - (clock.millis() / 1000) % 60));
            response.setContentType("text/plain;charset=UTF-8");
            response.getWriter().write("Too many requests from your address. Wait a minute and try again.");
            return;
        }
        if (windows.size() > 10_000) {
            windows.values().removeIf(w -> w.minute() != minute);   // forget old windows
        }
        chain.doFilter(request, response);
    }
}
