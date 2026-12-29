package com.hasanka.security.integration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hasanka.security.api.controller.AdminController;
import com.hasanka.security.auth.dto.LoginRequest;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.RefreshTokenRepository;
import com.hasanka.security.domain.repository.TokenBlacklistRepository;
import com.hasanka.security.domain.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.*;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

/**
 * Integration tests verifying RBAC, fine-grained permissions, SpEL resource ownership
 * (IDOR/BOLA prevention), custom JSON 401/403 responses, admin security actions,
 * and OWASP HTTP security response headers.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthorizationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private UserRepository userRepository;

    @Autowired
    private RefreshTokenRepository refreshTokenRepository;

    @Autowired
    private TokenBlacklistRepository tokenBlacklistRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    private User regularUser;
    private User managerUser;
    private User adminUser;

    @BeforeEach
    void setUpUsers() {
        tokenBlacklistRepository.deleteAll();
        refreshTokenRepository.deleteAll();
        userRepository.deleteAll();

        regularUser = createUser("user@test.com", "User@1234", Role.USER);
        managerUser = createUser("manager@test.com", "Manager@1234", Role.MANAGER);
        adminUser = createUser("admin@test.com", "Admin@1234", Role.ADMIN);
    }

    @Test
    @DisplayName("Public routes should succeed without auth and include OWASP security headers")
    void shouldAllowPublicRouteWithSecurityHeaders() throws Exception {
        mockMvc.perform(get("/api/v1/public/info"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.application").exists())
                .andExpect(header().string("X-Content-Type-Options", "nosniff"))
                .andExpect(header().string("X-Frame-Options", "DENY"))
                .andExpect(header().string("Referrer-Policy", "no-referrer"))
                .andExpect(header().exists("Content-Security-Policy"));
    }

    @Test
    @DisplayName("Unauthenticated requests to protected routes should return 401 JSON from CustomAuthenticationEntryPoint")
    void shouldReturn401JsonWhenUnauthenticated() throws Exception {
        mockMvc.perform(get("/api/v1/users/profile"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.code").value("AUTH_UNAUTHORIZED"));
    }

    @Test
    @DisplayName("USER role can access own resources but gets 403 on other users, manager, and admin endpoints")
    void shouldEnforceUserRoleAndOwnershipBoundaries() throws Exception {
        String userToken = loginAndGetAccessToken("user@test.com", "User@1234");

        // Allowed: own profile
        mockMvc.perform(get("/api/v1/users/profile")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("user@test.com"));

        // Allowed: ownership check passes for own email
        mockMvc.perform(get("/api/v1/users/by-email/user@test.com")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("user@test.com"));

        // Forbidden (IDOR / BOLA prevented by @PreAuthorize SpEL): accessing another user's email
        mockMvc.perform(get("/api/v1/users/by-email/admin@test.com")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTH_ACCESS_DENIED"));

        // Allowed (@PostAuthorize passes for own UUID)
        mockMvc.perform(get("/api/v1/users/{id}", regularUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("user@test.com"));

        // Forbidden (@PostAuthorize blocks reading another user's UUID)
        mockMvc.perform(get("/api/v1/users/{id}", adminUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTH_ACCESS_DENIED"));

        // Forbidden: manager and admin routes
        mockMvc.perform(get("/api/v1/manager/reports")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTH_ACCESS_DENIED"));

        mockMvc.perform(get("/api/v1/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTH_ACCESS_DENIED"));
    }

    @Test
    @DisplayName("MANAGER role can access user & manager endpoints but gets 403 on admin endpoints")
    void shouldEnforceManagerRoleBoundaries() throws Exception {
        String managerToken = loginAndGetAccessToken("manager@test.com", "Manager@1234");

        mockMvc.perform(get("/api/v1/manager/reports")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + managerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scope").value("manager:read"));

        mockMvc.perform(post("/api/v1/manager/approvals")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + managerToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("APPROVED"));

        mockMvc.perform(get("/api/v1/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + managerToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("AUTH_ACCESS_DENIED"));
    }

    @Test
    @DisplayName("ADMIN role can access all endpoints, inspect any user, promote roles, and unlock accounts")
    void shouldAllowAdminOperations() throws Exception {
        String adminToken = loginAndGetAccessToken("admin@test.com", "Admin@1234");

        // Admin bypasses ownership check via 'or hasRole(ADMIN)'
        mockMvc.perform(get("/api/v1/users/by-email/user@test.com")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.email").value("user@test.com"));

        // List all users
        mockMvc.perform(get("/api/v1/admin/users")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(3));

        // Promote regularUser to MANAGER
        mockMvc.perform(patch("/api/v1/admin/users/{id}/role", regularUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new AdminController.UpdateRoleRequest(Role.MANAGER))))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.role").value("MANAGER"));

        // Lock regularUser then unlock via admin endpoint
        regularUser.setAccountNonLocked(false);
        regularUser.setFailedLoginAttempts(5);
        userRepository.save(regularUser);

        mockMvc.perform(post("/api/v1/admin/users/{id}/unlock", regularUser.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk());

        // Security audit summary (requires audit:read)
        mockMvc.perform(get("/api/v1/admin/audit-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalUsers").value(3));
    }

    @Test
    @DisplayName("CORS should allow configured origins and reject untrusted origins on preflight")
    void shouldEnforceCorsOriginAllowlist() throws Exception {
        // Allowed origin from application.yml
        mockMvc.perform(options("/api/v1/public/info")
                        .header(HttpHeaders.ORIGIN, "http://localhost:3000")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET"))
                .andExpect(status().isOk())
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN, "http://localhost:3000"))
                .andExpect(header().string(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS, "true"));

        // Untrusted origin MUST be rejected
        mockMvc.perform(options("/api/v1/public/info")
                        .header(HttpHeaders.ORIGIN, "https://evil-attacker.example.com")
                        .header(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "GET"))
                .andExpect(status().isForbidden())
                .andExpect(header().doesNotExist(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN));
    }

    private User createUser(String email, String rawPassword, Role role) {
        return userRepository.save(User.builder()
                .firstName(role.name())
                .lastName("Tester")
                .email(email)
                .password(passwordEncoder.encode(rawPassword))
                .role(role)
                .enabled(true)
                .accountNonLocked(true)
                .build());
    }

    private String loginAndGetAccessToken(String email, String password) throws Exception {
        MvcResult result = mockMvc.perform(post("/api/v1/auth/login")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(objectMapper.writeValueAsString(new LoginRequest(email, password))))
                .andExpect(status().isOk())
                .andReturn();
        return objectMapper.readTree(result.getResponse().getContentAsString())
                .get("accessToken").asText();
    }
}
