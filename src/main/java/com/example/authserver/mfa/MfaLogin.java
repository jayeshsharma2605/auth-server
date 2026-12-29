package com.example.authserver.mfa;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

/**
 * The state "password OK, MFA code still missing", kept in the HTTP session.
 * While it is set, MfaPendingFilter lets the browser reach ONLY the code page (and logout).
 */
public final class MfaLogin {

    static final String PENDING_USER = MfaLogin.class.getName() + ".PENDING_USER";

    private MfaLogin() {
    }

    public static void start(HttpServletRequest request, String username) {
        request.getSession().setAttribute(PENDING_USER, username);
    }

    /** The user who still has to enter a code, or null. */
    public static String pendingUser(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        return session == null ? null : (String) session.getAttribute(PENDING_USER);
    }

    public static void complete(HttpServletRequest request) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.removeAttribute(PENDING_USER);
        }
    }
}
