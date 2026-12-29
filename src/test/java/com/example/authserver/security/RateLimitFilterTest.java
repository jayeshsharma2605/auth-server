package com.example.authserver.security;

import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

import static org.assertj.core.api.Assertions.assertThat;

class RateLimitFilterTest {

    private final RateLimitFilter filter = new RateLimitFilter(3,
            Clock.fixed(Instant.parse("2026-12-30T10:00:10Z"), ZoneOffset.UTC));

    @Test
    void fourthLoginPostFromTheSameIpInOneMinuteIsRefused() throws Exception {
        for (int i = 0; i < 3; i++) {
            assertThat(post("/login", "10.0.0.1").getStatus()).isEqualTo(200);
        }
        MockHttpServletResponse refused = post("/login", "10.0.0.1");
        assertThat(refused.getStatus()).isEqualTo(429);
        assertThat(refused.getHeader("Retry-After")).isEqualTo("50");
    }

    @Test
    void otherIpsAndOtherRequestsAreNotAffected() throws Exception {
        for (int i = 0; i < 5; i++) {
            post("/login", "10.0.0.1");
        }
        assertThat(post("/login", "10.0.0.2").getStatus()).isEqualTo(200);     // another address
        assertThat(post("/oauth2/introspect", "10.0.0.1").getStatus()).isEqualTo(200);   // not a limited path

        MockHttpServletRequest get = new MockHttpServletRequest("GET", "/login");
        get.setRemoteAddr("10.0.0.1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(get, response, new MockFilterChain());
        assertThat(response.getStatus()).isEqualTo(200);                        // only POSTs count
    }

    private MockHttpServletResponse post(String path, String ip) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", path);
        request.setRemoteAddr(ip);
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(request, response, new MockFilterChain());
        return response;
    }
}
