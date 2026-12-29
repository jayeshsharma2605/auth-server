package com.example.authserver.web.admin;

import com.example.authserver.security.AuditLog;
import com.example.authserver.user.Application;
import com.example.authserver.user.ApplicationRepository;
import com.example.authserver.user.Permission;
import com.example.authserver.user.PermissionRepository;
import com.example.authserver.user.Role;
import com.example.authserver.user.RoleRepository;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.bind.annotation.*;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Applications (APIs that trust auth-server), their permissions and roles. Needs application:manage.
 *
 *   GET  /api/admin/applications                                     all, with permissions and roles
 *   POST /api/admin/applications                                     {"name": "library-api", "description": "..."}
 *   POST /api/admin/applications/{app}/permissions                   {"name": "book:read", "description": "..."}
 *   POST /api/admin/applications/{app}/roles                         {"name": "LIBRARIAN", "permissions": ["book:read"]}
 *   PUT  /api/admin/applications/{app}/roles/{role}/permissions      {"permissions": ["book:read", "book:write"]}
 *
 * The application name is also the scope a client asks for and the token audience, so a new
 * application also needs that scope on its clients (POST /api/admin/clients).
 */
@RestController
@RequestMapping("/api/admin/applications")
@PreAuthorize("hasAuthority('application:manage')")
public class ApplicationAdminController {

    private final ApplicationRepository applications;
    private final PermissionRepository permissions;
    private final RoleRepository roles;
    private final AuditLog auditLog;

    public ApplicationAdminController(ApplicationRepository applications, PermissionRepository permissions,
                                      RoleRepository roles, AuditLog auditLog) {
        this.applications = applications;
        this.permissions = permissions;
        this.roles = roles;
        this.auditLog = auditLog;
    }

    public record ApplicationResponse(String name, String description, List<String> permissions, List<RoleResponse> roles) {
    }

    public record RoleResponse(String name, String description, List<String> permissions) {
        static RoleResponse of(Role role) {
            return new RoleResponse(role.getName(), role.getDescription(),
                    role.getPermissions().stream().map(Permission::getName).sorted().toList());
        }
    }

    public record CreateApplicationRequest(
            @NotBlank @Size(max = 100) @Pattern(regexp = "[a-z0-9][a-z0-9-]*", message = "use lower-case letters, digits and -")
            String name,
            @Size(max = 200) String description) {
    }

    public record CreatePermissionRequest(@NotBlank @Size(max = 100) String name, @Size(max = 200) String description) {
    }

    public record CreateRoleRequest(
            @NotBlank @Size(max = 50) @Pattern(regexp = "[A-Z][A-Z0-9_]*", message = "use upper-case letters, digits and _")
            String name,
            @Size(max = 200) String description,
            List<String> permissions) {
    }

    public record RolePermissionsRequest(List<String> permissions) {
    }

    @GetMapping
    @Transactional(readOnly = true)
    public List<ApplicationResponse> list() {
        return applications.findAll().stream()
                .sorted((a, b) -> a.getName().compareTo(b.getName()))
                .map(this::response)
                .toList();
    }

    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public ApplicationResponse create(@Valid @RequestBody CreateApplicationRequest request) {
        if (applications.findByName(request.name()).isPresent()) {
            throw new IllegalStateException("Application '" + request.name() + "' exists");
        }
        Application application = applications.save(new Application(request.name(), request.description()));
        auditLog.event("APPLICATION_CREATED", application.getName(), null);
        return response(application);
    }

    @PostMapping("/{app}/permissions")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public ApplicationResponse addPermission(@PathVariable String app, @Valid @RequestBody CreatePermissionRequest request) {
        Application application = application(app);
        if (permissions.findByApplicationNameAndName(app, request.name()).isPresent()) {
            throw new IllegalStateException("Permission '" + request.name() + "' exists in '" + app + "'");
        }
        permissions.save(new Permission(application, request.name(), request.description()));
        auditLog.event("PERMISSION_CREATED", app, request.name());
        return response(application);
    }

    @PostMapping("/{app}/roles")
    @ResponseStatus(HttpStatus.CREATED)
    @Transactional
    public ApplicationResponse addRole(@PathVariable String app, @Valid @RequestBody CreateRoleRequest request) {
        Application application = application(app);
        if (roles.findByApplicationNameAndName(app, request.name()).isPresent()) {
            throw new IllegalStateException("Role '" + request.name() + "' exists in '" + app + "'");
        }
        Role role = new Role(application, request.name(), request.description());
        role.setPermissions(permissionsOf(app, request.permissions()));
        roles.save(role);
        auditLog.event("ROLE_CREATED", app, request.name() + " " + role.getPermissions().size() + " permission(s)");
        return response(application);
    }

    @PutMapping("/{app}/roles/{roleName}/permissions")
    @Transactional
    public RoleResponse setRolePermissions(@PathVariable String app, @PathVariable String roleName,
                                           @RequestBody RolePermissionsRequest request) {
        Role role = roles.findByApplicationNameAndName(app, roleName)
                .orElseThrow(() -> new NotFoundException("No role '" + roleName + "' in application '" + app + "'"));
        role.setPermissions(permissionsOf(app, request.permissions()));
        auditLog.event("ROLE_PERMISSIONS_SET", app, roleName + " " + request.permissions());
        return RoleResponse.of(role);
    }

    private Application application(String name) {
        return applications.findByName(name).orElseThrow(() -> new NotFoundException("No application '" + name + "'"));
    }

    /** The named permissions of ONE application: a role can never carry another application's permissions. */
    private Set<Permission> permissionsOf(String app, List<String> names) {
        Set<Permission> result = new HashSet<>();
        for (String name : names == null ? List.<String>of() : names) {
            result.add(permissions.findByApplicationNameAndName(app, name)
                    .orElseThrow(() -> new IllegalArgumentException("No permission '" + name + "' in application '" + app + "'")));
        }
        return result;
    }

    private ApplicationResponse response(Application application) {
        return new ApplicationResponse(application.getName(), application.getDescription(),
                permissions.findByApplicationNameOrderByName(application.getName()).stream().map(Permission::getName).toList(),
                roles.findByApplicationNameOrderByName(application.getName()).stream().map(RoleResponse::of).toList());
    }
}
