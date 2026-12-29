package com.hasanka.security;

import com.hasanka.security.config.SecurityProperties;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.scheduling.annotation.EnableScheduling;

/**
 * Entry point for the Spring Security Learning reference application.
 *
 * <p>Key annotations used here:
 * <ul>
 *   <li>{@link EnableConfigurationProperties} registers our type-safe {@link SecurityProperties}
 *       class so JWT, CORS, and brute-force lockout settings are validated at startup.</li>
 *   <li>{@link EnableScheduling} enables periodic background cleanup of expired refresh tokens
 *       and expired blacklisted JWT JTIs so database tables never grow unbounded.</li>
 * </ul>
 */
@SpringBootApplication
@EnableConfigurationProperties(SecurityProperties.class)
@EnableScheduling
public class SpringSecurityLearningApplication {

    public static void main(String[] args) {
        SpringApplication.run(SpringSecurityLearningApplication.class, args);
    }
}
