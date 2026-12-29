package com.example.authserver.user;

import jakarta.persistence.*;

/**
 * One thing a user may do in ONE application (table app_permission),
 * e.g. application "student-api", name "student:read".
 * It ends up in that application's tokens ("authorities" claim), where the API checks it with
 * hasAuthority("student:read") / its @Can… annotations.
 */
@Entity
@Table(name = "app_permission")
public class Permission {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.EAGER, optional = false)
    @JoinColumn(name = "application_id", nullable = false)
    private Application application;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(length = 200)
    private String description;

    protected Permission() {
        // required by JPA
    }

    public Permission(Application application, String name, String description) {
        this.application = application;
        this.name = name;
        this.description = description;
    }

    public Long getId() { return id; }
    public Application getApplication() { return application; }
    public String getName() { return name; }
    public String getDescription() { return description; }

    /** True if this permission belongs to the application with this name. */
    public boolean belongsTo(String applicationName) {
        return application != null && application.getName().equals(applicationName);
    }
}
