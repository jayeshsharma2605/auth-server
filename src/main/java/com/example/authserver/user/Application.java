package com.example.authserver.user;

import jakarta.persistence.*;

import java.time.LocalDateTime;

/**
 * An API that trusts auth-server's tokens (table application), e.g. "student-api".
 * Its name is used as the token audience ("aud") and as the scope a client asks for,
 * so a token for student-api carries only student-api permissions.
 * auth-server is itself an application ("auth-server"), for its own admin features.
 */
@Entity
@Table(name = "application")
public class Application {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 100)
    private String name;

    @Column(length = 200)
    private String description;

    @Column(nullable = false, updatable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    protected Application() {
        // required by JPA
    }

    public Application(String name, String description) {
        this.name = name;
        this.description = description;
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public String getDescription() { return description; }
    public LocalDateTime getCreatedAt() { return createdAt; }
}
