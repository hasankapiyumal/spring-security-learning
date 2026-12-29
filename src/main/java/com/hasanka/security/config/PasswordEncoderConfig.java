package com.hasanka.security.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.HashMap;
import java.util.Map;

/**
 * Dedicated configuration for our {@link PasswordEncoder} bean.
 *
 * <p>Kept separate from {@code SecurityConfig} so services like {@code AuthService} and
 * {@code OAuth2AuthenticationSuccessHandler} never form a circular bean dependency with the
 * HTTP {@code SecurityFilterChain} definitions.
 *
 * <h3>Higher-Security Password Hashing: Argon2id + {@link DelegatingPasswordEncoder}</h3>
 * <ul>
 *   <li><b>Argon2id (OWASP #1 Recommendation):</b> Memory-hard algorithm resisting GPU/ASIC
 *       cracking farms far better than CPU-only BCrypt, with no 72-byte truncation limit.</li>
 *   <li><b>Future-Proof Migration:</b> Prefixes stored hashes ({@code {argon2}$argon2id$...} or
 *       {@code {bcrypt}$2a$12$...}) so legacy BCrypt hashes keep working while all new hashes
 *       automatically use Argon2id.</li>
 * </ul>
 */
@Configuration
@RequiredArgsConstructor
public class PasswordEncoderConfig {

    private final SecurityProperties securityProperties;

    @Bean
    public PasswordEncoder passwordEncoder() {
        SecurityProperties.Password pwdProps = securityProperties.getPassword();

        Argon2PasswordEncoder argon2Encoder = new Argon2PasswordEncoder(
                pwdProps.getArgon2SaltLength(),
                pwdProps.getArgon2HashLength(),
                pwdProps.getArgon2Parallelism(),
                pwdProps.getArgon2MemoryKb(),
                pwdProps.getArgon2Iterations()
        );

        Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put("argon2", argon2Encoder);
        encoders.put("bcrypt", new BCryptPasswordEncoder(12));

        return new DelegatingPasswordEncoder("argon2", encoders);
    }

    /**
     * Exposes Spring Security's {@link AuthenticationManager} so {@code AuthService} can
     * trigger credential verification cleanly during {@code POST /api/v1/auth/login}.
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }
}
