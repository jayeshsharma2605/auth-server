package com.example.authserver.user;

/** Names auth-server itself relies on. Application-specific roles are data, not constants. */
public final class RoleNames {

    /** auth-server's own application name (seeded by V2). */
    public static final String AUTH_SERVER_APPLICATION = "auth-server";

    /** The role that administers auth-server (users, applications, clients). */
    public static final String ADMIN = "ADMIN";

    private RoleNames() {
    }
}
