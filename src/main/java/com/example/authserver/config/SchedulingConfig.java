package com.example.authserver.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.annotation.EnableScheduling;

/** Turns on @Scheduled jobs (CleanupJob). */
@Configuration
@EnableScheduling
public class SchedulingConfig {
}
