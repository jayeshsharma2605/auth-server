package com.example.authserver;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/*
 * auth-server: the identity provider (OpenID Connect / OAuth 2.1) for single sign-on.
 * It owns users, roles, permissions and the registered client apps, lsshows the login page,
 * keeps the SSO session and issues signed tokens. Other apps only trust its tokens.
 */
@SpringBootApplication
public class AuthServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(AuthServerApplication.class, args);
    }
}
