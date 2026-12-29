package com.example.authserver.mail;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

/**
 * DEVELOPMENT email: nothing is sent, the email is written to the log (logger "EMAIL"), so you can click
 * the verification / reset link from the console.
 *
 * The links in these emails give access to an account: never use this in production. Replace it with an
 * SMTP implementation of EmailSender for real deployments: app.mail.mode=smtp (SmtpEmailSender).
 */
@Component
@ConditionalOnProperty(name = "app.mail.mode", havingValue = "log", matchIfMissing = true)
public class LoggingEmailSender implements EmailSender {

    private static final Logger email = LoggerFactory.getLogger("EMAIL");

    @Override
    public void send(String to, String subject, String body) {
        email.info("""

                ---------------- EMAIL (dev: not sent) ----------------
                To:      {}
                Subject: {}

                {}
                -------------------------------------------------------""", to, subject, body);
    }
}
