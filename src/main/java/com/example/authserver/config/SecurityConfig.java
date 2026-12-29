package com.example.authserver.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerChain(HttpSecurity http) throws Exception {
        http
                .oauth2AuthorizationServer(authorizationServer -> {
                    // This chain handles ONLY the protocol endpoints
                    http.securityMatcher(authorizationServer.getEndpointsMatcher());
                    // OpenID Connect on top of OAuth 2.1: ID token, /userinfo, discovery, /connect/logout
                    authorizationServer.oidc(Customizer.withDefaults());
                })
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                // Not logged in yet? A BROWSER (asks for text/html) is sent to the login page;
                // after login, Spring returns it to the saved /oauth2/authorize request.
                // Other callers get a plain 401.
                .exceptionHandling(exceptions -> exceptions.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/login"),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
                // /userinfo is called with an access token: accept and check JWTs (uses the JwtDecoder bean from 7.1)
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()));
        return http.build();
    }

    @Bean
    @Order(2)
    public SecurityFilterChain loginChain(HttpSecurity http) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/login", "/error", "/favicon.ico", "/css/**").permitAll()
                        .anyRequest().authenticated())
                // The login form: POST /login checks the password via DatabaseUserDetailsService + BCrypt,
                // then stores the user in the HTTP session (the SSO session).
                // CSRF protection stays ON (the default): a browser form must carry the hidden _csrf token.
                .formLogin(Customizer.withDefaults());
        return http.build();
    }
}
