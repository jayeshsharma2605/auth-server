package com.example.authserver.security;

import com.example.authserver.user.AppUser;
import com.example.authserver.user.AppUserRepository;
import com.example.authserver.user.Permission;
import com.example.authserver.user.Role;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Set;
import java.util.TreeSet;

/**
 * The heart of the per-application model: what may this user do IN THIS application?
 *
 *   ROLE_<name>  for each role the user has in that application, and for each global role
 *   <permission> for each permission of those roles that belongs to that application,
 *                and each permission granted to the user directly in that application
 *
 * A token for "student-api" is built from forApplication(user, "student-api") only, so it never
 * carries permissions of another application, even for the same user and the same login.
 */
@Service
public class ApplicationAuthorities {

    private final AppUserRepository appUserRepository;

    public ApplicationAuthorities(AppUserRepository appUserRepository) {
        this.appUserRepository = appUserRepository;
    }

    /** Authorities of a user in one application; empty if the user does not exist. */
    @Transactional(readOnly = true)
    public Set<String> forApplication(String username, String applicationName) {
        return appUserRepository.findByUsername(username)
                .map(user -> of(user, applicationName))
                .orElseGet(TreeSet::new);
    }

    /** Pure function over an already-loaded user: easy to unit test. Sorted for readable tokens. */
    public static Set<String> of(AppUser user, String applicationName) {
        Set<String> authorities = new TreeSet<>();
        for (Role role : user.getRoles()) {
            if (role.isGlobal()) {
                authorities.add("ROLE_" + role.getName());
            } else if (role.belongsTo(applicationName)) {
                authorities.add("ROLE_" + role.getName());
                for (Permission permission : role.getPermissions()) {
                    if (permission.belongsTo(applicationName)) {
                        authorities.add(permission.getName());
                    }
                }
            }
        }
        for (Permission permission : user.getPermissions()) {
            if (permission.belongsTo(applicationName)) {
                authorities.add(permission.getName());
            }
        }
        return authorities;
    }
}
