package com.example.authserver.config;

import com.example.authserver.mfa.MfaAwareLoginSuccessHandler;
import com.example.authserver.mfa.MfaPendingFilter;
import com.example.authserver.security.TokenVersionValidator;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.RoleNames;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.session.SessionRegistry;
import org.springframework.security.core.session.SessionRegistryImpl;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.authentication.LockedException;
import org.springframework.security.web.authentication.ExceptionMappingAuthenticationFailureHandler;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;

import java.util.Collection;
import java.util.Map;

/**
 * Three filter chains, tried in order:
 *   1. the OAuth2 / OpenID Connect protocol endpoints (/oauth2/**, /userinfo, /connect/logout, discovery)
 *   2. the admin API (/api/admin/**): bearer access tokens for application "auth-server" only
 *   3. everything else: login (password, then the MFA code if the user has MFA), the SSO session,
 *      self-service pages (sign up, confirm email, forgot / reset password) and "my account" 
 *
 * app.security.require-https=true (prod profile) redirects plain HTTP to HTTPS in all three.
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity            // @PreAuthorize on the admin API
public class SecurityConfig {

    private final boolean requireHttps;
    private final SessionRegistry sessionRegistry = new SessionRegistryImpl();

    public SecurityConfig(@Value("${app.security.require-https:false}") boolean requireHttps) {
        this.requireHttps = requireHttps;
    }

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
                // /userinfo is called with an access token: checked by the JwtDecoder bean (signature,
                // expiry, issuer AND "ver" = current token_version, so revoked tokens fail at once)
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(Customizer.withDefaults()))
                // Password OK but MFA code still missing: no authorization code for any client yet
                .addFilterAfter(new MfaPendingFilter(), SecurityContextHolderFilter.class);
        trackSessions(http);
        httpsIfRequired(http);
        return http.build();
    }

    /**
     * Admin API for auth-server itself. Called with an access token for application "auth-server"
     * (scope auth-server, so aud = auth-server); permissions come from the token's "authorities" claim,
     * e.g. user:manage. Each endpoint checks its permission with @PreAuthorize.
     * No session, no cookies, so no CSRF.
     */
    @Bean
    @Order(2)
    public SecurityFilterChain adminApiChain(HttpSecurity http, JWKSource<SecurityContext> jwkSource,
                                             AppUserRepository appUserRepository,
                                             @Value("${app.auth-server.issuer}") String issuer) throws Exception {
        http
                .securityMatcher("/api/admin/**")
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .csrf(csrf -> csrf.disable())
                .oauth2ResourceServer(resourceServer -> resourceServer.jwt(jwt -> jwt
                        .decoder(adminApiDecoder(jwkSource, appUserRepository, issuer))
                        .jwtAuthenticationConverter(authoritiesFromClaim())));
        httpsIfRequired(http);
        return http.build();
    }

    @Bean
    @Order(3)
    public SecurityFilterChain loginChain(HttpSecurity http, AppUserRepository appUserRepository) throws Exception {
        http
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers("/login", "/error", "/favicon.ico", "/css/**",
                                "/register", "/verify-email", "/forgot-password", "/reset-password",
                                "/actuator/health", "/actuator/prometheus").permitAll()   // actuator: management port, 127.0.0.1 only
                        .anyRequest().authenticated())
                // auth-server's own login page (LoginController). POST /login checks the password via
                // DatabaseUserDetailsService + BCrypt and stores the user in the HTTP session (the SSO session).
                // CSRF protection stays ON (the default): every form carries the hidden _csrf token.
                .formLogin(form -> form
                        .loginPage("/login")
                        .successHandler(new MfaAwareLoginSuccessHandler(appUserRepository))
                        .failureHandler(loginFailureHandler()))
                .logout(logout -> logout.logoutSuccessUrl("/login?logout"))
                .addFilterAfter(new MfaPendingFilter(), SecurityContextHolderFilter.class);
        trackSessions(http);
        httpsIfRequired(http);
        return http.build();
    }

    /** Why the login failed, as a query parameter the login page turns into a clear message. */
    private static ExceptionMappingAuthenticationFailureHandler loginFailureHandler() {
        ExceptionMappingAuthenticationFailureHandler handler = new ExceptionMappingAuthenticationFailureHandler();
        handler.setDefaultFailureUrl("/login?error");
        handler.setExceptionMappings(Map.of(
                LockedException.class.getName(), "/login?locked",
                DisabledException.class.getName(), "/login?disabled"));
        return handler;
    }

    /**
     * Every login session is recorded in the SessionRegistry, so UserRevocationService can end all
     * sessions of one user (password change, disable, revoke). Both browser-facing chains check it:
     * an expired session is refused on the login pages AND at /oauth2/authorize.
     */
    @Bean
    public SessionRegistry sessionRegistry() {
        return sessionRegistry;
    }

    /** Tells the SessionRegistry when a session times out, so it does not grow forever. */
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    private void trackSessions(HttpSecurity http) throws Exception {
        http.sessionManagement(session -> session
                .maximumSessions(-1)                         // no limit on parallel logins
                .sessionRegistry(sessionRegistry)
                .expiredUrl("/login?expired"));
    }

    private void httpsIfRequired(HttpSecurity http) throws Exception {
        if (requireHttps) {
            http.redirectToHttps(Customizer.withDefaults());
        }
    }

    /** Same signature/expiry/issuer/"ver" checks as /userinfo, plus: aud must contain "auth-server". */
    private static JwtDecoder adminApiDecoder(JWKSource<SecurityContext> jwkSource,
                                              AppUserRepository appUserRepository, String issuer) {
        NimbusJwtDecoder decoder = (NimbusJwtDecoder) OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
        OAuth2TokenValidator<Jwt> audience = new JwtClaimValidator<Collection<String>>("aud",
                aud -> aud != null && aud.contains(RoleNames.AUTH_SERVER_APPLICATION));
        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(issuer),
                audience,
                new TokenVersionValidator(appUserRepository)));
        return decoder;
    }

    /** Authorities = the token's "authorities" claim as is (ROLE_ADMIN, user:manage, ...). */
    private static JwtAuthenticationConverter authoritiesFromClaim() {
        JwtGrantedAuthoritiesConverter authorities = new JwtGrantedAuthoritiesConverter();
        authorities.setAuthoritiesClaimName("authorities");
        authorities.setAuthorityPrefix("");
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(authorities);
        return converter;
    }
}
