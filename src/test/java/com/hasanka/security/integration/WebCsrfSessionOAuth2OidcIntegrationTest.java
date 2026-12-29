package com.hasanka.security.integration;

import com.hasanka.security.domain.entity.AuthProvider;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.RefreshTokenRepository;
import com.hasanka.security.domain.repository.TokenBlacklistRepository;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.oauth2.CustomOAuth2UserService;
import com.hasanka.security.security.oauth2.CustomOidcUserService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.security.oauth2.core.user.DefaultOAuth2User;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.*;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration tests covering the upgraded & newly added security pillars:
 * <ul>
 *   <li>Higher-security Password Hashing ({@code DelegatingPasswordEncoder} defaulting to Argon2id + BCrypt compatibility)</li>
 *   <li>CSRF Protection on stateful {@code /web/**} routes (CookieCsrfTokenRepository + SpaCsrfTokenRequestHandler)</li>
 *   <li>Stateless vs. Stateful Session isolation between {@code @Order(1)} and {@code @Order(2)} filter chains</li>
 *   <li>OAuth 2.0 Basics (GitHub redirect, {@code CustomOAuth2UserService}, unverified-email collision defense)</li>
 *   <li>OpenID Connect (OIDC 1.0) Basics (Google OIDC redirect, {@code CustomOidcUserService}, ID Token claims)</li>
 * </ul>
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class WebCsrfSessionOAuth2OidcIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private CustomOAuth2UserService customOAuth2UserService;

    @Autowired
    private CustomOidcUserService customOidcUserService;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private TokenBlacklistRepository tokenBlacklistRepository;

    @BeforeEach
    void cleanDatabase() {
        tokenBlacklistRepository.deleteAll();
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();
    }

    // =========================================================================
    // 1. Higher-Security Password Hashing (Argon2id + DelegatingPasswordEncoder)
    // =========================================================================
    @Test
    @DisplayName("PasswordEncoder should hash new passwords with Argon2id and still verify legacy {bcrypt} hashes")
    void shouldUseArgon2idByDefaultAndSupportLegacyBcrypt() {
        String encoded = passwordEncoder.encode("SuperSecretPassphrase@2026!");

        assertThat(encoded).startsWith("{argon2}$argon2id$");
        assertThat(passwordEncoder.matches("SuperSecretPassphrase@2026!", encoded)).isTrue();
        assertThat(passwordEncoder.matches("WrongPassword", encoded)).isFalse();

        // Backward compatibility: legacy BCrypt hash stored with {bcrypt} prefix still verifies cleanly
        String legacyBcrypt = "{bcrypt}" + new BCryptPasswordEncoder(10).encode("LegacyPass@123");
        assertThat(passwordEncoder.matches("LegacyPass@123", legacyBcrypt)).isTrue();
    }

    // =========================================================================
    // 2. CSRF Protection (Stateful Chain @Order(2))
    // =========================================================================
    @Test
    @DisplayName("Stateful /web/** POST should require a valid CSRF token (403 without, 200 with)")
    void shouldEnforceCsrfOnStatefulWebEndpoints() throws Exception {
        // Bootstrap CSRF token & verify XSRF-TOKEN cookie is issued
        mockMvc.perform(get("/web/csrf-token"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN"))
                .andExpect(jsonPath("$.token").isNotEmpty())
                .andExpect(cookie().exists("XSRF-TOKEN"));

        // Authenticated POST WITHOUT CSRF token -> MUST be blocked with 403 Forbidden!
        mockMvc.perform(post("/web/secure-action")
                        .with(user("alice@example.com").roles("USER")))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTH_ACCESS_DENIED"));

        // Authenticated POST WITH valid CSRF token -> 200 OK!
        mockMvc.perform(post("/web/secure-action")
                        .with(user("alice@example.com").roles("USER"))
                        .with(csrf()))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("ACCEPTED"))
                .andExpect(jsonPath("$.performedBy").value("alice@example.com"));
    }

    // =========================================================================
    // 3. Session Security (Stateless API vs. Stateful Web Isolation)
    // =========================================================================
    @Test
    @DisplayName("API filter chain must remain strictly stateless while Web chain manages hardened sessions")
    void shouldEnforceStatelessApiAndStatefulWebSessions() throws Exception {
        // Chain 1 (/api/**): MUST NOT create an HttpSession
        MvcResult apiResult = mockMvc.perform(get("/api/v1/public/info"))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(apiResult.getRequest().getSession(false)).isNull();

        // Chain 2 (/web/**): Authenticated browser session reports session metadata safely
        mockMvc.perform(get("/web/session-info")
                        .with(user("bob@example.com").roles("USER")))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.authenticatedAs").value("bob@example.com"));
    }

    // =========================================================================
    // 4. OAuth 2.0 Basics (GitHub Authorization Code Flow & User Provisioning)
    // =========================================================================
    @Test
    @DisplayName("OAuth 2.0 GitHub flow should redirect with state param, provision user, and block unverified collision")
    void shouldSupportOAuth2AuthorizationAndUserProvisioning() throws Exception {
        // 1. Authorization Code redirect to GitHub includes CSRF 'state' parameter
        mockMvc.perform(get("/oauth2/authorization/github"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", containsString("https://github.com/login/oauth/authorize")))
                .andExpect(header().string("Location", containsString("state=")));

        // 2. CustomOAuth2UserService provisions a new GITHUB user with RBAC authorities
        OAuth2User rawGitHubUser = new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("OAUTH2_USER")),
                Map.of("id", 987654, "login", "octocat", "name", "Octo Cat", "email", "octo@github.dev"),
                "login"
        );
        OAuth2User enriched = customOAuth2UserService.enrichOAuth2User("github", rawGitHubUser);

        assertThat(enriched.getName()).isEqualTo("octo@github.dev");
        assertThat(enriched.getAuthorities())
                .extracting("authority")
                .contains("ROLE_USER", "user:read", "user:write");

        User stored = userRepository.findByEmailIgnoreCase("octo@github.dev").orElseThrow();
        assertThat(stored.getAuthProvider()).isEqualTo(AuthProvider.GITHUB);
        assertThat(stored.getPassword()).isNull();

        // 3. Account takeover defense: unverified GitHub email colliding with an existing LOCAL user MUST fail!
        userRepository.save(User.builder()
                .firstName("Local")
                .lastName("Owner")
                .email("victim@example.com")
                .password(passwordEncoder.encode("Strong@123"))
                .role(Role.ADMIN)
                .authProvider(AuthProvider.LOCAL)
                .build());

        OAuth2User collidingGitHubUser = new DefaultOAuth2User(
                List.of(new SimpleGrantedAuthority("OAUTH2_USER")),
                Map.of("id", 11111, "login", "attacker", "email", "victim@example.com"),
                "login"
        );
        assertThatThrownBy(() -> customOAuth2UserService.enrichOAuth2User("github", collidingGitHubUser))
                .isInstanceOf(OAuth2AuthenticationException.class);

        // 4. Runtime inspection via MockMvc oauth2Login() post-processor
        mockMvc.perform(get("/web/auth-identity")
                        .with(oauth2Login().attributes(attrs -> attrs.put("email", "octo@github.dev"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.protocol").value("OAuth 2.0"))
                .andExpect(jsonPath("$.hasIdToken").value(false));
    }

    // =========================================================================
    // 5. OpenID Connect (OIDC 1.0) Basics (Google ID Token + email_verified Check)
    // =========================================================================
    @Test
    @DisplayName("OIDC Google flow should redirect with openid scope & nonce, enforce email_verified, and expose ID Token claims")
    void shouldSupportOidcAuthorizationAndIdTokenVerification() throws Exception {
        // 1. Authorization Code redirect to Google includes openid scope, state, and nonce
        mockMvc.perform(get("/oauth2/authorization/google"))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string("Location", containsString("https://accounts.google.com/o/oauth2/v2/auth")))
                .andExpect(header().string("Location", containsString("openid")))
                .andExpect(header().string("Location", containsString("nonce=")));

        // 2. CustomOidcUserService accepts verified OIDC ID Token and maps RBAC authorities
        OidcIdToken verifiedIdToken = OidcIdToken.withTokenValue("mock-verified-id-token")
                .issuer("https://accounts.google.com")
                .subject("google-sub-12345")
                .audience(List.of("test-google-client-id"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(3600))
                .claim("email", "oidc.user@gmail.com")
                .claim("email_verified", true)
                .claim("given_name", "Oidc")
                .claim("family_name", "Learner")
                .claim("nonce", "test-nonce-xyz")
                .build();

        OidcUser rawOidcUser = new DefaultOidcUser(
                List.of(new SimpleGrantedAuthority("OIDC_USER")),
                verifiedIdToken,
                "email"
        );
        OidcUser enrichedOidc = customOidcUserService.enrichOidcUser(rawOidcUser);

        assertThat(enrichedOidc.getName()).isEqualTo("oidc.user@gmail.com");
        assertThat(enrichedOidc.getAuthorities())
                .extracting("authority")
                .contains("ROLE_USER", "user:read", "user:write");
        assertThat(userRepository.findByEmailIgnoreCase("oidc.user@gmail.com"))
                .isPresent()
                .get()
                .extracting(User::getAuthProvider, User::isEmailVerified)
                .containsExactly(AuthProvider.GOOGLE, true);

        // 3. OIDC Security Check: unverified email_verified=false MUST be rejected!
        OidcIdToken unverifiedIdToken = OidcIdToken.withTokenValue("mock-unverified-id-token")
                .issuer("https://accounts.google.com")
                .subject("google-sub-99999")
                .claim("email", "unverified@gmail.com")
                .claim("email_verified", false)
                .build();
        OidcUser unverifiedOidcUser = new DefaultOidcUser(
                List.of(new SimpleGrantedAuthority("OIDC_USER")),
                unverifiedIdToken,
                "email"
        );
        assertThatThrownBy(() -> customOidcUserService.enrichOidcUser(unverifiedOidcUser))
                .isInstanceOf(OAuth2AuthenticationException.class);

        // 4. Runtime inspection via MockMvc oidcLogin() post-processor
        mockMvc.perform(get("/web/auth-identity")
                        .with(oidcLogin().idToken(token -> token
                                .issuer("https://accounts.google.com")
                                .subject("google-sub-12345")
                                .claim("email", "oidc.user@gmail.com")
                                .claim("email_verified", true)
                                .claim("nonce", "test-nonce-xyz"))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.protocol").value("OpenID Connect (OIDC 1.0)"))
                .andExpect(jsonPath("$.hasIdToken").value(true))
                .andExpect(jsonPath("$.idTokenClaims.sub").value("google-sub-12345"))
                .andExpect(jsonPath("$.idTokenClaims.email_verified").value(true));
    }
}
