package com.example.authserver.mail;

/** Sends one email. Today: LoggingEmailSender (dev). Later: an SMTP implementation, same interface. */
public interface EmailSender {

    void send(String to, String subject, String body);
}
