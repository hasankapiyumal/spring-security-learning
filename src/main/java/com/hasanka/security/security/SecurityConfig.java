package com.hasanka.security.security;

import com.hasanka.security.config.SecurityProperties;
import com.hasanka.security.domain.entity.Permission;
import com.hasanka.security.security.csrf.SpaCsrfTokenRequestHandler;
import com.hasanka.security.security.handler.CustomAccessDeniedHandler;
import com.hasanka.security.security.handler.CustomAuthenticationEntryPoint;
import com.hasanka.security.security.jwt.JwtAuthenticationFilter;
import com.hasanka.security.security.oauth2.CustomOAuth2UserService;
import com.hasanka.security.security.oauth2.CustomOidcUserService;
import com.hasanka.security.security.oauth2.OAuth2AuthenticationFailureHandler;
import com.hasanka.security.security.oauth2.OAuth2AuthenticationSuccessHandler;
import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.HeadersConfigurer;
import org.springframework.security.config.annotation.web.configurers.SessionManagementConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.header.writers.ReferrerPolicyHeaderWriter;
import org.springframework.security.web.session.HttpSessionEventPublisher;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/**
 * Central Spring Security 6 configuration demonstrating the <b>Dual {@code SecurityFilterChain}
 * Architecture</b> used in real-world enterprise applications:
 *
 * <ol>
 *   <li><b>Chain 1 ({@code @Order(1)} — {@code /api/**}, {@code /actuator/**}):</b>
 *       100% <b>Stateless</b> REST API authenticated via {@code Authorization: Bearer <JWT>}.
 *       CSRF is disabled ONLY on this chain because browsers never auto-attach Bearer headers.</li>
 *   <li><b>Chain 2 ({@code @Order(2)} — {@code /web/**}, {@code /oauth2/**}, {@code /login/**}):</b>
 *       <b>Stateful</b> browser / OAuth 2.0 / OpenID Connect (OIDC) chain with:
 *       <ul>
 *         <li><b>CSRF ENABLED</b> via {@link CookieCsrfTokenRepository} + {@link SpaCsrfTokenRequestHandler} (BREACH-safe).</li>
 *         <li><b>Session Security Hardening:</b> {@code changeSessionId()} fixation defense + concurrent session cap.</li>
 *         <li><b>OAuth 2.0 & OIDC Login:</b> GitHub (OAuth 2.0) and Google (OIDC 1.0).</li>
 *       </ul>
 *   </li>
 * </ol>
 */
@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final JwtAuthenticationFilter jwtAuthenticationFilter;
    private final CustomAuthenticationEntryPoint authenticationEntryPoint;
    private final CustomAccessDeniedHandler accessDeniedHandler;
    private final CustomOAuth2UserService customOAuth2UserService;
    private final CustomOidcUserService customOidcUserService;
    private final OAuth2AuthenticationSuccessHandler oAuth2AuthenticationSuccessHandler;
    private final OAuth2AuthenticationFailureHandler oAuth2AuthenticationFailureHandler;
    private final SecurityProperties securityProperties;

    @Value("${spring.h2.console.enabled:false}")
    private boolean h2ConsoleEnabled;

    // =========================================================================
    // FILTER CHAIN 1: Stateless Bearer-JWT REST API (/api/**, /actuator/**)
    // =========================================================================
    @Bean
    @Order(1)
    public SecurityFilterChain apiSecurityFilterChain(HttpSecurity http) throws Exception {
        http
                // Scope this chain strictly to REST API & Actuator endpoints
                .securityMatcher("/api/**", "/actuator/**")

                // 1. CSRF disabled ONLY for stateless Authorization: Bearer API endpoints
                .csrf(AbstractHttpConfigurer::disable)

                // 2. Explicit allowlist CORS
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // 3. OWASP HTTP Security Response Headers
                .headers(this::configureSecurityHeaders)

                // 4. Stateless sessions (never creates HttpSession / JSESSIONID)
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // 5. Disable stateful form login & HTTP Basic on API routes
                .formLogin(AbstractHttpConfigurer::disable)
                .httpBasic(AbstractHttpConfigurer::disable)

                // 6. Standardized JSON 401 & 403 handlers
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                )

                // 7. URL-level authorization rules (top-to-bottom, first match wins)
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/api/v1/auth/register",
                                "/api/v1/auth/login",
                                "/api/v1/auth/refresh"
                        ).permitAll()
                        .requestMatchers("/api/v1/public/**", "/actuator/health").permitAll()
                        .requestMatchers(HttpMethod.GET, "/api/v1/manager/**")
                                .hasAuthority(Permission.MANAGER_READ.getAuthority())
                        .requestMatchers("/api/v1/manager/**")
                                .hasAnyRole("MANAGER", "ADMIN")
                        .requestMatchers("/api/v1/admin/**", "/actuator/**")
                                .hasRole("ADMIN")
                        .anyRequest().authenticated()
                )

                // 8. Validate Bearer JWT early in the filter chain
                .addFilterBefore(jwtAuthenticationFilter, UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    // =========================================================================
    // FILTER CHAIN 2: Stateful Web, CSRF, Session Security, OAuth 2.0 & OIDC
    // =========================================================================
    @Bean
    @Order(2)
    public SecurityFilterChain webAndOAuth2SecurityFilterChain(HttpSecurity http) throws Exception {
        http
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                .headers(this::configureSecurityHeaders)

                // 1. CSRF Protection ENABLED (Industry-standard SPA Double-Submit Cookie + BREACH XOR)
                //    State-changing requests (POST/PUT/PATCH/DELETE) to /web/** MUST include a valid
                //    X-XSRF-TOKEN header or _csrf parameter, otherwise Spring returns 403 Forbidden!
                .csrf(csrf -> {
                    csrf.csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse());
                    csrf.csrfTokenRequestHandler(new SpaCsrfTokenRequestHandler());
                    if (h2ConsoleEnabled) {
                        csrf.ignoringRequestMatchers("/h2-console/**");
                    }
                })

                // 2. Enterprise Session Security Hardening
                .sessionManagement(session -> session
                        // Create a session only when needed (e.g., during OAuth2 state/nonce & browser login)
                        .sessionCreationPolicy(SessionCreationPolicy.IF_REQUIRED)
                        // Rotates session ID immediately upon login -> prevents Session Fixation attacks!
                        .sessionFixation(SessionManagementConfigurer.SessionFixationConfigurer::changeSessionId)
                        // Limits each user to 1 concurrent browser session (new login expires oldest session)
                        .maximumSessions(1)
                        .maxSessionsPreventsLogin(false)
                )

                // 3. OAuth 2.0 (GitHub) + OpenID Connect 1.0 (Google) Federated Login
                .oauth2Login(oauth2 -> oauth2
                        .userInfoEndpoint(userInfo -> userInfo
                                // Plain OAuth 2.0 providers (no 'openid' scope, e.g., GitHub)
                                .userService(customOAuth2UserService)
                                // OpenID Connect providers ('openid' scope + signed ID Token JWT, e.g., Google)
                                .oidcUserService(customOidcUserService)
                        )
                        .successHandler(oAuth2AuthenticationSuccessHandler)
                        .failureHandler(oAuth2AuthenticationFailureHandler)
                )

                // 4. Clean JSON 401/403 responses for protected /web/** endpoints
                .exceptionHandling(exceptions -> exceptions
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler)
                )

                // 5. Route authorization for stateful & OAuth2/OIDC endpoints
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers("/web/csrf-token", "/oauth2/**", "/login/**").permitAll();
                    if (h2ConsoleEnabled) {
                        auth.requestMatchers("/h2-console/**").permitAll();
                    }
                    auth.anyRequest().authenticated();
                });

        return http.build();
    }

    /**
     * OWASP-recommended HTTP response headers applied across both filter chains.
     */
    private void configureSecurityHeaders(HeadersConfigurer<HttpSecurity> headers) {
        // Prevents MIME-type sniffing (X-Content-Type-Options: nosniff)
        headers.contentTypeOptions(contentType -> {});

        // Prevents Clickjacking (sameOrigin ONLY when dev H2 console is enabled; otherwise strict DENY)
        if (h2ConsoleEnabled) {
            headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::sameOrigin);
        } else {
            headers.frameOptions(HeadersConfigurer.FrameOptionsConfig::deny);
        }

        // Content Security Policy (defense against XSS/script injection)
        headers.contentSecurityPolicy(csp -> csp.policyDirectives(
                h2ConsoleEnabled
                        ? "default-src 'self' 'unsafe-inline'; frame-ancestors 'self'"
                        : "default-src 'none'; frame-ancestors 'none'"
        ));

        // Prevents leaking sensitive URLs/tokens via the Referer header
        headers.referrerPolicy(referrer ->
                referrer.policy(ReferrerPolicyHeaderWriter.ReferrerPolicy.NO_REFERRER));

        // Prevents browsers/proxies from caching sensitive authenticated responses
        headers.cacheControl(cache -> {});
    }

    /**
     * Publishes Servlet container session lifecycle events to Spring Security so
     * {@code maximumSessions(1)} immediately tracks session invalidations and timeouts.
     */
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }

    /**
     * Configures explicit CORS rules from {@link SecurityProperties} so browser-based SPAs
     * on approved origins can call our API and CSRF-protected endpoints safely.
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
