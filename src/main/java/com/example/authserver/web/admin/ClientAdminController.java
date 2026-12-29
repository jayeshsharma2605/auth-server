package com.example.authserver.web.admin;

import com.example.authserver.security.AuditLog;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

/**
 * Client applications that log users in through auth-server. Needs client:manage.
 *
 *   GET    /api/admin/clients               all clients (never their secrets)
 *   POST   /api/admin/clients               register one; a confidential client's secret is returned ONCE
 *   DELETE /api/admin/clients/{clientId}    remove it, with all its tokens and consents
 *
 * Every client uses authorization code + PKCE. Confidential clients (a server that can keep a secret)
 * also get refresh tokens, rotated on every use. thirdParty=true shows the consent screen: the user
 * must approve which scopes the app may use.
 */
@RestController
@RequestMapping("/api/admin/clients")
@PreAuthorize("hasAuthority('client:manage')")
public class ClientAdminController {

    private final RegisteredClientRepository clients;
    private final JdbcTemplate jdbcTemplate;
    private final PasswordEncoder passwordEncoder;
    private final AuditLog auditLog;

    public ClientAdminController(RegisteredClientRepository clients, JdbcTemplate jdbcTemplate,
                                 PasswordEncoder passwordEncoder, AuditLog auditLog) {
        this.clients = clients;
        this.jdbcTemplate = jdbcTemplate;
        this.passwordEncoder = passwordEncoder;
        this.auditLog = auditLog;
    }

    public record CreateClientRequest(
            @NotBlank @Size(max = 100) @Pattern(regexp = "[a-z0-9][a-z0-9-]*", message = "use lower-case letters, digits and -")
            String clientId,
            @NotBlank @Size(max = 200) String clientName,
            Boolean confidential,                     // optional: missing = false (public client)
            Boolean thirdParty,                       // optional: missing = false (no consent screen)
            @NotEmpty List<@NotBlank String> redirectUris,
            List<String> postLogoutRedirectUris,
            @NotEmpty List<@NotBlank String> scopes,
            @Min(1) @Max(60) Integer accessTokenMinutes,
            @Min(1) @Max(90) Integer refreshTokenDays) {
    }

    public record ClientResponse(String clientId, String clientName, boolean confidential, boolean thirdParty,
                                 List<String> grantTypes, List<String> redirectUris, List<String> postLogoutRedirectUris,
                                 List<String> scopes, long accessTokenMinutes) {
        static ClientResponse of(RegisteredClient client) {
            return new ClientResponse(client.getClientId(), client.getClientName(),
                    !client.getClientAuthenticationMethods().contains(ClientAuthenticationMethod.NONE),
                    client.getClientSettings().isRequireAuthorizationConsent(),
                    client.getAuthorizationGrantTypes().stream().map(AuthorizationGrantType::getValue).sorted().toList(),
                    client.getRedirectUris().stream().sorted().toList(),
                    client.getPostLogoutRedirectUris().stream().sorted().toList(),
                    client.getScopes().stream().sorted().toList(),
                    client.getTokenSettings().getAccessTokenTimeToLive().toMinutes());
        }
    }

    /** The new client, plus its secret: shown only in this response, stored only as a hash. */
    public record CreatedClientResponse(ClientResponse client, String clientSecret) {
    }

    @GetMapping
    public List<ClientResponse> list() {
        return jdbcTemplate.queryForList("SELECT client_id FROM oauth2_registered_client ORDER BY client_id", String.class)
                .stream()
                .map(clients::findByClientId)
                .map(ClientResponse::of)
                .toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public CreatedClientResponse create(@Valid @RequestBody CreateClientRequest request) {
        if (clients.findByClientId(request.clientId()) != null) {
            throw new IllegalStateException("Client '" + request.clientId() + "' exists");
        }
        boolean confidential = Boolean.TRUE.equals(request.confidential());
        String secret = confidential ? newSecret() : null;

        RegisteredClient.Builder builder = RegisteredClient.withId(UUID.randomUUID().toString())
                .clientId(request.clientId())
                .clientName(request.clientName())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .redirectUris(uris -> uris.addAll(request.redirectUris()))
                .postLogoutRedirectUris(uris -> uris.addAll(request.postLogoutRedirectUris() == null
                        ? List.of() : request.postLogoutRedirectUris()))
                .scopes(scopes -> scopes.addAll(request.scopes()))
                .clientSettings(ClientSettings.builder()
                        .requireProofKey(true)
                        .requireAuthorizationConsent(Boolean.TRUE.equals(request.thirdParty()))
                        .build());

        TokenSettings.Builder tokens = TokenSettings.builder()
                .accessTokenTimeToLive(Duration.ofMinutes(request.accessTokenMinutes() == null ? 5 : request.accessTokenMinutes()));
        if (confidential) {
            builder.clientSecret(passwordEncoder.encode(secret))
                    .clientAuthenticationMethod(ClientAuthenticationMethod.CLIENT_SECRET_BASIC)
                    .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN);
            tokens.refreshTokenTimeToLive(Duration.ofDays(request.refreshTokenDays() == null ? 7 : request.refreshTokenDays()))
                    .reuseRefreshTokens(false);
        } else {
            builder.clientAuthenticationMethod(ClientAuthenticationMethod.NONE);   // public: PKCE, no refresh token
        }
        RegisteredClient client = builder.tokenSettings(tokens.build()).build();
        clients.save(client);
        auditLog.event("CLIENT_CREATED", client.getClientId(), confidential ? "confidential" : "public");
        return new CreatedClientResponse(ClientResponse.of(client), secret);
    }

    @DeleteMapping("/{clientId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    @Transactional
    public void delete(@PathVariable String clientId) {
        RegisteredClient client = clients.findByClientId(clientId);
        if (client == null) {
            throw new NotFoundException("No client '" + clientId + "'");
        }
        jdbcTemplate.update("DELETE FROM oauth2_authorization WHERE registered_client_id = ?", client.getId());
        jdbcTemplate.update("DELETE FROM oauth2_authorization_consent WHERE registered_client_id = ?", client.getId());
        jdbcTemplate.update("DELETE FROM oauth2_registered_client WHERE id = ?", client.getId());
        auditLog.event("CLIENT_DELETED", clientId, null);
    }

    private static String newSecret() {
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
