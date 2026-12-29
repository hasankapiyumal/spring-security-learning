package com.hasanka.security.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import lombok.Getter;
import lombok.Setter;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.util.List;

/**
 * Type-safe configuration properties bound to the {@code app.security.*} namespace
 * in {@code application.yml}.
 *
 * <p><b>Why use {@code @ConfigurationProperties} instead of scattered {@code @Value} annotations?</b>
 * <ul>
 *   <li>Centralizes all security configuration in one auditable place.</li>
 *   <li>Combined with {@code @Validated}, the application <b>fails fast on startup</b> if a
 *       critical setting (such as the JWT signing secret) is missing or invalid.</li>
 *   <li>Easier to mock or override cleanly in unit and integration tests.</li>
 * </ul>
 */
@Getter
@Setter
@Validated
@ConfigurationProperties(prefix = "app.security")
public class SecurityProperties {

    @Valid
    private Jwt jwt = new Jwt();

    @Valid
    private Password password = new Password();

    @Valid
    private Cors cors = new Cors();

    @Valid
    private Lockout lockout = new Lockout();

    /**
     * When true (dev profile only), {@code DataInitializer} seeds demo USER, MANAGER,
     * and ADMIN accounts for immediate hands-on learning.
     */
    private boolean seedDemoUsers = false;

    @Getter
    @Setter
    public static class Jwt {
        /**
         * Base64-encoded secret key for HMAC-SHA signing (HS256 requires at least 256 bits / 32 bytes).
         */
        @NotBlank(message = "app.security.jwt.secret-key must not be blank")
        private String secretKey;

        /**
         * Standard JWT 'iss' (issuer) claim identifying who minted the token.
         */
        @NotBlank
        private String issuer = "spring-security-learning";

        /**
         * Standard JWT 'aud' (audience) claim identifying the intended recipient API (RFC 8725).
         */
        @NotBlank
        private String audience = "spring-security-learning-api";

        /**
         * Allowed clock skew in seconds when validating {@code exp} and {@code nbf} claims.
         */
        @Min(0)
        private long clockSkewSeconds = 30L;

        /**
         * Access token lifetime in milliseconds (industry standard: 5 to 15 minutes).
         */
        @Min(60_000)
        private long accessTokenExpirationMs = 900_000L;

        /**
         * Refresh token lifetime in milliseconds (industry standard: 7 to 30 days).
         */
        @Min(60_000)
        private long refreshTokenExpirationMs = 604_800_000L;
    }

    @Getter
    @Setter
    public static class Password {
        /**
         * Argon2id parameters aligned with OWASP Password Storage Cheat Sheet (>= 19 MiB, >= 2 iterations).
         */
        @Min(16)
        private int argon2SaltLength = 16;

        @Min(32)
        private int argon2HashLength = 32;

        @Min(1)
        private int argon2Parallelism = 1;

        @Min(4096)
        private int argon2MemoryKb = 19456;

        @Min(1)
        private int argon2Iterations = 2;
    }

    @Getter
    @Setter
    public static class Cors {
        @NotEmpty
        private List<String> allowedOrigins = List.of("http://localhost:3000");

        @NotEmpty
        private List<String> allowedMethods = List.of("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS");

        @NotEmpty
        private List<String> allowedHeaders = List.of("Authorization", "Content-Type", "X-Requested-With", "X-XSRF-TOKEN");

        private List<String> exposedHeaders = List.of("Authorization");

        private boolean allowCredentials = true;

        @Min(0)
        private long maxAgeSeconds = 3600L;
    }

    @Getter
    @Setter
    public static class Lockout {
        /**
         * Number of consecutive bad password attempts before locking the account.
         */
        @Min(1)
        private int maxFailedAttempts = 5;

        /**
         * How long (in minutes) the account stays locked before automatically unlocking.
         */
        @Min(1)
        private int lockDurationMinutes = 15;
    }
}
