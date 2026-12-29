package com.example.authserver.mfa;

import com.example.authserver.user.AppUserRepository;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;

import java.io.IOException;

/**
 * After a correct password:
 *   MFA on  -> remember "code still missing" and show the code page (the saved /oauth2/authorize request
 *              stays saved; MfaController continues there after a valid code)
 *   MFA off -> continue as usual: back to the page that needed the login
 */
public class MfaAwareLoginSuccessHandler implements AuthenticationSuccessHandler {

    private final AppUserRepository users;
    private final SavedRequestAwareAuthenticationSuccessHandler continueToSavedRequest =
            new SavedRequestAwareAuthenticationSuccessHandler();

    public MfaAwareLoginSuccessHandler(AppUserRepository users) {
        this.users = users;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request, HttpServletResponse response,
                                        Authentication authentication) throws IOException, ServletException {
        boolean mfa = users.findByUsername(authentication.getName()).map(u -> u.isMfaEnabled()).orElse(false);
        if (mfa) {
            MfaLogin.start(request, authentication.getName());
            response.sendRedirect(request.getContextPath() + "/login/mfa");
            return;
        }
        continueToSavedRequest.onAuthenticationSuccess(request, response, authentication);
    }
}
