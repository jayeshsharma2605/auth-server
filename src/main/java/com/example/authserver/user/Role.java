package com.example.authserver.user;

import jakarta.persistence.*;

import java.util.HashSet;
import java.util.Set;

/**
 * A named bundle of permissions (table app_role).
 * Usually it belongs to one application ("STUDENT" in student-api); with no application it is a
 * global role. Names are unique per application, so "ADMIN" can exist in every application.
 * Stored without the "ROLE_" prefix; the application's token carries it as "ROLE_STUDENT".
 */
@Entity
@Table(name = "app_role")
public class Role {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // NULL = global role
    @ManyToOne(fetch = FetchType.EAGER)
    @JoinColumn(name = "application_id")
    private Application application;

    @Column(nullable = false, length = 50)
    private String name;

    @Column(length = 200)
    private String description;

    // EAGER: a token needs the role's permissions straight away
    @ManyToMany(fetch = FetchType.EAGER)
    @JoinTable(
            name = "role_permission",
            joinColumns = @JoinColumn(name = "role_id"),
            inverseJoinColumns = @JoinColumn(name = "permission_id"))
    private Set<Permission> permissions = new HashSet<>();

    protected Role() {
        // required by JPA
    }

    public Role(Application application, String name, String description) {
        this.application = application;
        this.name = name;
        this.description = description;
    }

    public Long getId() { return id; }
    public Application getApplication() { return application; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public Set<Permission> getPermissions() { return permissions; }

    /** Replaces all permissions of this role. */
    public void setPermissions(Set<Permission> permissions) {
        this.permissions.clear();
        this.permissions.addAll(permissions);
    }

    public boolean isGlobal() {
        return application == null;
    }

    /** True if this role belongs to the application with this name (global roles: false). */
    public boolean belongsTo(String applicationName) {
        return application != null && application.getName().equals(applicationName);
    }
}
