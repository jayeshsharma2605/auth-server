package com.example.authserver.web.admin;

/** Something named in an admin API path or body does not exist: answered with 404. */
public class NotFoundException extends RuntimeException {
    public NotFoundException(String message) {
        super(message);
    }
}
