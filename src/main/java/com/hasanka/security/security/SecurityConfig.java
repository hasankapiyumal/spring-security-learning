package com.hasanka.security.security;

import com.hasanka.security.config.SecurityProperties;
import com.hasanka.security.domain.entity.Permission;
import com.hasanka.security.security.handler.CustomAccessDeniedHandler;
import com.hasanka.security.security.handler.CustomAuthenticationEntryPoint;
import com.hasanka.security.security.jwt.JwtAuthenticationFilter;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * Central Spring Security 6 configuration defining the entire HTTP security posture of the application.
 *
 * <h3>Key Spring Security 6 Patterns Demonstrated Here</h3>
 * <ul>
 *   <li><b>Component-Based {@link SecurityFilterChain} Bean:</b> Replaces the deprecated
 *       {@code WebSecurityConfigurerAdapter} from Spring Security 5.</li>
 *   <li><b>Lambda DSL:</b> Every security concern ({@code csrf}, {@code cors}, {@code headers},
 *       {@code sessionManagement}, {@code exceptionHandling}, {@code authorizeHttpRequests})
 *       is configured cleanly via Spring Security 6's Lambda DSL.</li>
 *   <li><b>{@code @EnableMethodSecurity}:</b> Activates {@code @PreAuthorize}, {@code @PostAuthorize},
 *       and SpEL-based resource ownership checks at the controller/service layer (defense in depth!).</li>
 * </ul>
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final CustomUserDetailsService userDetailsService;
    private final CustomAuthenticationEntryPoint authenticationEntryPoint;
    private final CustomAccessDeniedHandler accessDeniedHandler;
    private final SecurityProperties securityProperties;

    @Value("${spring.h2.console.enabled:false}")
    private boolean h2ConsoleEnabled;

    /**
     * Defines the ordered chain of Servlet Filters that inspect every incoming HTTP request.
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // -------------------------------------------------------------------------
                // 1. CSRF Protection
                // -------------------------------------------------------------------------
                // Disabled ONLY because this API is 100% STATELESS and authenticates via
                // the explicit "Authorization: Bearer <jwt>" header (which browsers NEVER
                // attach automatically on cross-site requests).
                // IMPORTANT: If you ever store JWTs or sessions in HttpOnly cookies, you MUST
                // re-enable CSRF protection with CookieCsrfTokenRepository!
                .csrf(AbstractHttpConfigurer::disable)

                // -------------------------------------------------------------------------
                // 2. CORS (Cross-Origin Resource Sharing)
                // -------------------------------------------------------------------------
                // Applies our explicit allowlist of frontend origins/methods/headers from
                // SecurityProperties instead of permissive wildcards.
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // -------------------------------------------------------------------------
                // 3. HTTP Security Response Headers (OWASP Hardening)
                // -------------------------------------------------------------------------
                .headers(headers -> {
                    // Prevents MIME-type sniffing (X-Content-Type-Options: nosniff)
                    headers.contentTypeOptions(contentType -> {});

                    // Prevents Clickjacking: allows same-origin frames ONLY in dev for H2 Console,
                    // otherwise sends strict X-Frame-Options: DENY
                    if (h2ConsoleEnabled) {
                        headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin);
                    } else {
                        headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny);
                    }

                    // Restricts what resources can load (defense against XSS/injection)
                    headers.contentSecurityPolicy(csp -> csp.policyDirectives(
                            h2ConsoleEnabled
                                    ? "default-src 'self' 'unsafe-inline'; frame-ancestors 'self'"
                                    : "default-src 'none'; frame-ancestors 'none'"
                    ));

                    // Prevents leaking URLs/tokens via the Referer header
                    headers.referrerPolicy(referrer ->
                            referrer.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER));

                    // Prevents browsers/proxies from caching sensitive authenticated API responses
                    headers.cacheControl(cache -> {});
                })

                // -------------------------------------------------------------------------
                // 4. Stateless Session Management
                // -------------------------------------------------------------------------
                // Tells Spring Security NEVER to create or use an HttpSession / JSESSIONID.
                // Every request must carry its own valid Bearer JWT.
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // -------------------------------------------------------------------------
                // 5. Disable Built-In Stateful Login Mechanisms
                // -------------------------------------------------------------------------
                // We handle login via JSON REST endpoints (/api/v1/auth/login), so disable
                // default HTML form login and HTTP Basic challenge popups.
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)

                // -------------------------------------------------------------------------
                // 6. Standardized JSON Error Handling for 401 & 403
                // -------------------------------------------------------------------------
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                )

                // -------------------------------------------------------------------------
                // 7. URL-Level Authorization Rules (Evaluated Top-to-Bottom — First Match Wins!)
                // -------------------------------------------------------------------------
                .authorizeHttpRequests(auth -> {
                    // Public authentication endpoints (must NOT require an existing JWT)
                    auth.requestMatchers(
                            "/api/v1/auth/register",
                            "/api/v1/auth/login",
                            "/api/v1/auth/refresh"
                    ).permitAll();

                    // Public health & informational endpoints
                    auth.requestMatchers("/api/v1/public/**", "/actuator/health").permitAll();

                    // Allow H2 console ONLY when explicitly enabled (dev profile)
                    if (h2ConsoleEnabled) {
                        auth.requestMatchers("/h2-console/**").permitAll();
                    }

                    // Role + Permission based route guards (Layer 1 of Defense-in-Depth;
                    // individual controller methods also declare @PreAuthorize as Layer 2!)
                    auth.requestMatchers(HttpMethod.GET, "/api/v1/manager/**")
                            .hasAuthority(Permission.MANAGER_READ.getAuthority());
                    auth.requestMatchers("/api/v1/manager/**")
                            .hasAnyRole("MANAGER", "ADMIN");

                    auth.requestMatchers("/api/v1/admin/**", "/actuator/**")
                            .hasRole("ADMIN");

                    // Default-deny posture: EVERY other endpoint requires a valid authenticated user
                    auth.anyRequest().authenticated();
                })

                // -------------------------------------------------------------------------
                // 8. Wire Custom AuthenticationProvider & JWT Filter
                // -------------------------------------------------------------------------
                .authenticationProvider(authenticationProvider())
                // Run JwtAuthenticationFilter BEFORE UsernamePasswordAuthenticationFilter so
                // Bearer tokens populate SecurityContextHolder early in the filter chain.
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    /**
     * BCrypt password encoder with cost factor 12 (~250ms per hash on modern CPUs).
     *
     * <p><b>Why BCrypt?</b> Unlike fast hashes (SHA-256/MD5), BCrypt is deliberately slow and
     * automatically generates a unique cryptographic salt per password, defending against rainbow
     * tables and GPU brute-force attacks.
     */
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(12);
    }

    /**
     * Connects our {@link CustomUserDetailsService} and {@link PasswordEncoder} so
     * {@code AuthenticationManager} knows how to validate email + password logins.
     */
    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(userDetailsService);
        provider.setPasswordEncoder(passwordEncoder());
        // Keep hideUserNotFoundExceptions = true (default) so attackers cannot enumerate
        // which emails exist by comparing "User not found" vs "Bad password" errors!
        provider.setHideUserNotFoundExceptions(true);
        return provider;
    }

    /**
     * Exposes Spring Security's {@link AuthenticationManager} so {@code AuthService} can
     * trigger credential verification cleanly during {@code POST /api/v1/auth/login}.
     */
    @Bean
    public AuthenticationManager authenticationManager(AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }

    /**
     * Configures explicit CORS rules from {@link SecurityProperties} so browser-based SPAs
     * on approved origins can call our API safely.
     */
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        SecurityProperties.Cors corsProps = securityProperties.getCors();

        CorsConfiguration configuration = new CorsConfiguration();
        configuration.setAllowedOrigins(corsProps.getAllowedOrigins());
        configuration.setAllowedMethods(corsProps.getAllowedMethods());
        configuration.setAllowedHeaders(corsProps.getAllowedHeaders());
        configuration.setExposedHeaders(corsProps.getExposedHeaders());
        configuration.setAllowCredentials(corsProps.isAllowCredentials());
        configuration.setMaxAge(corsProps.getMaxAgeSeconds());

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}
