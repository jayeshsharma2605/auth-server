package com.example.authserver.web.admin;

import com.example.authserver.security.AccessTokenClaimsCustomizer;
import com.example.authserver.user.AppUser;
import com.example.authserver.user.Role;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

/**
 * Least privilege for SERVICE callers of the admin API.
 *
 * A person (token with "ver") is limited only by their permissions. An application calling as itself
 * (client_credentials token, no "ver", sub = its client id, e.g. "student-api") may manage only ITS OWN
 * users: it may grant and remove roles of its own application only, and change an account (password,
 * disable, lock, ...) only if every role of that account belongs to its application. So student-api can
 * manage students and trainees, but never the auth-server admin or another application's users.
 */
@Component
public class AdminCaller {

    /** The client id if the caller is an application acting as itself, otherwise null. */
    public String serviceClient() {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication instanceof JwtAuthenticationToken token
                && token.getToken().getClaim(AccessTokenClaimsCustomizer.VERSION_CLAIM) == null) {
            return token.getToken().getSubject();
        }
        return null;
    }

    public void checkMayAssign(String application) {
        String client = serviceClient();
        if (client != null && !client.equals(application)) {
            throw new AccessDeniedException("Client '" + client + "' may only assign roles of its own application");
        }
    }

    public void checkMayChange(AppUser user) {
        String client = serviceClient();
        if (client == null) {
            return;
        }
        for (Role role : user.getRoles()) {
            if (!role.belongsTo(client)) {
                throw new AccessDeniedException("Client '" + client + "' may not change user '"
                        + user.getUsername() + "': it has roles outside " + client);
            }
        }
    }
}
