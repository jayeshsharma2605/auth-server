package com.example.authserver.security;

import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

/**
 * Security audit trail: one line per security-relevant event, on its own logger "AUDIT", so it can be
 * sent to a separate file or log system (logging.level.AUDIT / a logback appender).
 *
 *   AUDIT action=LOGIN_FAILED actor=- target=student1 detail=attempt 2
 *   AUDIT action=USER_DISABLED actor=admin target=student1 detail=-
 *
 * Never logs passwords, tokens or codes.
 *
 * Every event is also counted as the metric auth_events_total{action="LOGIN_FAILED"} (Prometheus), so a
 * dashboard or alert can watch logins, failures and lockouts without reading logs.
 */
@Component
public class AuditLog {

    private static final Logger audit = LoggerFactory.getLogger("AUDIT");

    private final MeterRegistry meters;

    @Autowired
    public AuditLog(MeterRegistry meters) {
        this.meters = meters;
    }

    /** For unit tests: counts into a throw-away registry. */
    public AuditLog() {
        this(new SimpleMeterRegistry());
    }

    /** An event caused by the currently logged-in user (or "-" when nobody is). */
    public void event(String action, String target, Object detail) {
        Authentication current = SecurityContextHolder.getContext().getAuthentication();
        String actor = current != null && current.isAuthenticated() ? current.getName() : "-";
        event(action, actor, target, detail);
    }

    public void event(String action, String actor, String target, Object detail) {
        audit.info("action={} actor={} target={} detail={}", action, actor, target, detail == null ? "-" : detail);
        meters.counter("auth.events", "action", action).increment();
    }
}
