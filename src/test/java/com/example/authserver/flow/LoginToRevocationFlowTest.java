package com.example.authserver.flow;

import com.example.authserver.security.UserRevocationService;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.RoleRepository;
import com.jayway.jsonpath.JsonPath;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.util.UriComponentsBuilder;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestBuilders.formLogin;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.httpBasic;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * The whole OAuth2 / OpenID Connect flow, end to end, through the real filter chains and the real
 * auth_db (every change is rolled back at the end):
 *
 *   login -> /oauth2/authorize (code + PKCE) -> /oauth2/token -> claims -> /userinfo -> refresh (rotation)
 *   -> introspection -> revoke -> everything refused ; and the login lockout.
 *
 * Uses the dev clients (demo-client) and the dev seed (student-api roles), like a local run.
 */
@SpringBootTest(properties = "app.security.rate-limit.requests-per-minute=10000")   // many logins in a few seconds
@AutoConfigureMockMvc
@Transactional
class LoginToRevocationFlowTest {

    private static final String USERNAME = "flow-test-user";
    private static final String PASSWORD = "flow-test-password-1";
    private static final String CLIENT = "demo-client";
    private static final String REDIRECT_URI = "http://127.0.0.1:8081/login/oauth2/code/idp";

    @Autowired MockMvc mvc;
    @Autowired AppUserRepository users;
    @Autowired RoleRepository roles;
    @Autowired PasswordEncoder passwordEncoder;
    @Autowired UserRevocationService revocation;
    @Autowired com.example.authserver.mfa.MfaRecoveryService recoveryCodes;
    @Autowired com.example.authserver.mfa.TotpService totp;
    @Value("${app.dev.demo-client-secret}") String clientSecret;
    @Value("${app.dev.student-api-secret}") String studentApiSecret;

    @BeforeEach
    void createUser() {
        AppUser user = new AppUser(USERNAME, passwordEncoder.encode(PASSWORD));
        user.setEmail("flow-test@example.com");
        user.setEmailVerified(true);
        user.addRole(roles.findByApplicationNameAndName("student-api", "STUDENT").orElseThrow());
        users.save(user);
    }

    @Test
    void loginTokenRefreshUserinfoIntrospectAndRevoke() throws Exception {
        // 1. Log in at auth-server: the SSO session
        MockHttpSession session = login(PASSWORD);

        // 2. Authorization code + PKCE
        String verifier = "flow-test-verifier-0123456789-abcdefghijklmnopqrstuvwxyz";
        MvcResult authorize = mvc.perform(get("/oauth2/authorize").session(session)
                        .queryParam("response_type", "code")
                        .queryParam("client_id", CLIENT)
                        .queryParam("redirect_uri", REDIRECT_URI)
                        .queryParam("scope", "openid profile email student-api")
                        .queryParam("state", "state-1")
                        .queryParam("code_challenge", challenge(verifier))
                        .queryParam("code_challenge_method", "S256"))
                .andExpect(status().is3xxRedirection())
                .andReturn();
        Map<String, List<String>> query = UriComponentsBuilder.fromUriString(authorize.getResponse().getRedirectedUrl())
                .build().getQueryParams();
        assertThat(query.get("state")).containsExactly("state-1");
        String code = query.get("code").getFirst();

        // 3. Code -> tokens (confidential client: secret + the PKCE verifier)
        String tokens = mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT, clientSecret))
                        .param("grant_type", "authorization_code")
                        .param("code", code)
                        .param("redirect_uri", REDIRECT_URI)
                        .param("code_verifier", verifier))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String accessToken = JsonPath.read(tokens, "$.access_token");
        String refreshToken = JsonPath.read(tokens, "$.refresh_token");
        assertThat((String) JsonPath.read(tokens, "$.id_token")).isNotBlank();

        // 4. The access token is for student-api only, with the user's student-api permissions
        String claims = payload(accessToken);
        assertThat(JsonPath.<String>read(claims, "$.sub")).isEqualTo(USERNAME);
        // One audience is written as a plain string in the JWT ("aud": "student-api"); Spring reads it as a list
        Object audience = JsonPath.read(claims, "$.aud");
        assertThat(audience instanceof List<?> list ? list : List.of(audience)).containsExactly("student-api");
        assertThat(JsonPath.<List<String>>read(claims, "$.authorities")).contains("ROLE_STUDENT", "student:read");
        assertThat(JsonPath.<Integer>read(claims, "$.ver")).isZero();

        // 5. /userinfo with the access token
        String userinfo = mvc.perform(get("/userinfo").header("Authorization", "Bearer " + accessToken))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        assertThat(JsonPath.<String>read(userinfo, "$.email")).isEqualTo("flow-test@example.com");

        // 6. Refresh: new access AND new refresh token (rotation); the old refresh token is dead
        String refreshed = mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT, clientSecret))
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String newAccessToken = JsonPath.read(refreshed, "$.access_token");
        String newRefreshToken = JsonPath.read(refreshed, "$.refresh_token");
        assertThat(newRefreshToken).isNotEqualTo(refreshToken);
        mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT, clientSecret))
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", refreshToken))
                .andExpect(status().isBadRequest());

        // 7. Introspection (what student-api asks): active
        assertThat(introspect(newAccessToken)).isTrue();

        // 8. Revoke the user: every token and session is refused at once
        revocation.revokeAll(USERNAME);

        assertThat(introspect(newAccessToken)).isFalse();
        mvc.perform(get("/userinfo").header("Authorization", "Bearer " + newAccessToken))
                .andExpect(status().isUnauthorized());
        mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT, clientSecret))
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", newRefreshToken))
                .andExpect(status().isBadRequest());
    }

    @Test
    void disabledUserCannotRefresh() throws Exception {
        MockHttpSession session = login(PASSWORD);
        String verifier = "flow-test-verifier-disabled-0123456789-abcdefghijklmnop";
        MvcResult authorize = mvc.perform(get("/oauth2/authorize").session(session)
                        .queryParam("response_type", "code").queryParam("client_id", CLIENT)
                        .queryParam("redirect_uri", REDIRECT_URI).queryParam("scope", "openid student-api")
                        .queryParam("state", "s").queryParam("code_challenge", challenge(verifier))
                        .queryParam("code_challenge_method", "S256"))
                .andReturn();
        String code = UriComponentsBuilder.fromUriString(authorize.getResponse().getRedirectedUrl())
                .build().getQueryParams().get("code").getFirst();
        String tokens = mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT, clientSecret))
                        .param("grant_type", "authorization_code").param("code", code)
                        .param("redirect_uri", REDIRECT_URI).param("code_verifier", verifier))
                .andReturn().getResponse().getContentAsString();

        revocation.disable(USERNAME);

        mvc.perform(post("/oauth2/token").with(httpBasic(CLIENT, clientSecret))
                        .param("grant_type", "refresh_token")
                        .param("refresh_token", JsonPath.<String>read(tokens, "$.refresh_token")))
                .andExpect(status().isBadRequest());
        mvc.perform(formLogin().user(USERNAME).password(PASSWORD))
                .andExpect(redirectedUrl("/login?disabled"));
    }

    @Test
    void fiveWrongPasswordsLockTheAccountEvenForTheRightPassword() throws Exception {
        for (int i = 0; i < 5; i++) {
            mvc.perform(formLogin().user(USERNAME).password("wrong-" + i)).andExpect(redirectedUrl("/login?error"));
        }
        mvc.perform(formLogin().user(USERNAME).password(PASSWORD)).andExpect(redirectedUrl("/login?locked"));
    }

    @Test
    void unknownUserGetsTheSameMessageAsAWrongPassword() throws Exception {
        mvc.perform(formLogin().user("no-such-user-xyz").password("whatever"))
                .andExpect(redirectedUrl("/login?error"));
    }

    @Test
    void serviceClientManagesOnlyItsOwnUsers() throws Exception {
        // student-api, acting as itself, gets a service token for the admin API
        String answer = mvc.perform(post("/oauth2/token").with(httpBasic("student-api", studentApiSecret))
                        .param("grant_type", "client_credentials")
                        .param("scope", "auth-server"))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        String bearer = "Bearer " + JsonPath.<String>read(answer, "$.access_token");

        // Allowed: create a user and give it a student-api role
        mvc.perform(post("/api/admin/users").header("Authorization", bearer)
                        .contentType("application/json")
                        .content("{\"username\":\"svc-created-user\",\"password\":\"svc-created-pass-1\"}"))
                .andExpect(status().isCreated());
        mvc.perform(post("/api/admin/users/svc-created-user/roles").header("Authorization", bearer)
                        .contentType("application/json")
                        .content("{\"application\":\"student-api\",\"role\":\"STUDENT\"}"))
                .andExpect(status().isOk());
        mvc.perform(post("/api/admin/users/svc-created-user/disable").header("Authorization", bearer))
                .andExpect(status().isOk());

        // Refused: roles of another application, and accounts with roles outside student-api
        mvc.perform(post("/api/admin/users/svc-created-user/roles").header("Authorization", bearer)
                        .contentType("application/json")
                        .content("{\"application\":\"auth-server\",\"role\":\"ADMIN\"}"))
                .andExpect(status().isForbidden());
        mvc.perform(post("/api/admin/users/admin/disable").header("Authorization", bearer))
                .andExpect(status().isForbidden());
        // ...and the applications/clients admin needs permissions a service token does not have
        mvc.perform(get("/api/admin/clients").header("Authorization", bearer))
                .andExpect(status().isForbidden());
    }

    @Test
    void lostPhoneRecoveryCodeOnceThenAdminResetsMfa() throws Exception {
        AppUser user = users.findByUsername(USERNAME).orElseThrow();
        user.enableMfa(totp.newSecret());
        String code = recoveryCodes.generate(user).getFirst();

        // Password OK -> the code page; nothing else is reachable yet (not even the account page)
        MvcResult afterPassword = mvc.perform(formLogin().user(USERNAME).password(PASSWORD))
                .andExpect(redirectedUrl("/login/mfa"))
                .andReturn();
        MockHttpSession session = (MockHttpSession) afterPassword.getRequest().getSession(false);
        mvc.perform(get("/").session(session)).andExpect(redirectedUrl("/login/mfa"));

        // A recovery code instead of the app code: signed in
        mvc.perform(post("/login/mfa").session(session).with(csrf()).param("code", code))
                .andExpect(redirectedUrl("/"));
        mvc.perform(get("/").session(session)).andExpect(status().isOk());

        // The same code a second time: refused
        MvcResult again = mvc.perform(formLogin().user(USERNAME).password(PASSWORD))
                .andExpect(redirectedUrl("/login/mfa")).andReturn();
        mvc.perform(post("/login/mfa").session((MockHttpSession) again.getRequest().getSession(false))
                        .with(csrf()).param("code", code))
                .andExpect(redirectedUrl("/login/mfa?error"));

        // No codes left / phone gone: an admin (here the student-api service) resets MFA -> password only again
        String answer = mvc.perform(post("/oauth2/token").with(httpBasic("student-api", studentApiSecret))
                        .param("grant_type", "client_credentials").param("scope", "auth-server"))
                .andReturn().getResponse().getContentAsString();
        mvc.perform(post("/api/admin/users/" + USERNAME + "/mfa/reset")
                        .header("Authorization", "Bearer " + JsonPath.<String>read(answer, "$.access_token")))
                .andExpect(status().isOk());
        mvc.perform(formLogin().user(USERNAME).password(PASSWORD)).andExpect(redirectedUrl("/"));
    }

    private MockHttpSession login(String password) throws Exception {
        MvcResult result = mvc.perform(formLogin().user(USERNAME).password(password))
                .andExpect(status().is3xxRedirection())
                .andExpect(redirectedUrl("/"))
                .andReturn();
        return (MockHttpSession) result.getRequest().getSession(false);
    }

    private boolean introspect(String token) throws Exception {
        String answer = mvc.perform(post("/oauth2/introspect").with(httpBasic(CLIENT, clientSecret))
                        .param("token", token))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();
        return JsonPath.read(answer, "$.active");
    }

    private static String challenge(String verifier) throws Exception {
        byte[] hash = MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
    }

    private static String payload(String jwt) {
        return new String(Base64.getUrlDecoder().decode(jwt.split("\\.")[1]), StandardCharsets.UTF_8);
    }
}
