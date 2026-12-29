package com.hasanka.security.api.controller;

import com.hasanka.security.auth.dto.UserProfileResponse;
import com.hasanka.security.common.exception.SecurityDomainException;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.RefreshTokenRepository;
import com.hasanka.security.domain.repository.TokenBlacklistRepository;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.service.LoginAttemptService;
import com.hasanka.security.security.service.TokenRevocationService;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotNull;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Administrative security management endpoints restricted to {@code ROLE_ADMIN} in
 * {@code SecurityConfig} AND guarded per-operation with granular {@code @PreAuthorize} permissions
 * ({@code admin:read}, {@code admin:write}, {@code audit:read}).
 *
 * <p>Demonstrates real-world security administration operations:
 * <ul>
 *   <li>Inspecting all registered users</li>
 *   <li>Updating a user's RBAC role</li>
 *   <li>Unlocking an account locked by brute-force protection</li>
 *   <li>Force-revoking all active refresh tokens of a compromised user</li>
 *   <li>Reading security audit counts</li>
 * </ul>
 */
@Slf4j
@RestController
@RequestMapping("/api/v1/admin")
@RequiredArgsConstructor
public class AdminController {

    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;
    private final TokenBlacklistRepository tokenBlacklistRepository;
    private final LoginAttemptService loginAttemptService;
    private final TokenRevocationService tokenRevocationService;

    @GetMapping("/users")
    @PreAuthorize("hasAuthority('admin:read')")
    public ResponseEntity<List<UserProfileResponse>> listAllUsers() {
        List<UserProfileResponse> users = userRepository.findAll().stream()
                .map(UserProfileResponse::from)
                .toList();
        return ResponseEntity.ok(users);
    }

    @PatchMapping("/users/{userId}/role")
    @PreAuthorize("hasAuthority('admin:write')")
    public ResponseEntity<UserProfileResponse> updateUserRole(
            @PathVariable("userId") UUID userId,
            @Valid @RequestBody UpdateRoleRequest request
    ) {
        User user = userRepository.findById(userId)
                .orElseThrow(() -> SecurityDomainException.userNotFound(userId.toString()));

        Role previousRole = user.getRole();
        user.setRole(request.role());
        User saved = userRepository.save(user);

        log.info("Admin updated role for email={} from {} to {}", saved.getEmail(), previousRole, saved.getRole());
        return ResponseEntity.ok(UserProfileResponse.from(saved));
    }

    @PostMapping("/users/{userId}/unlock")
    @PreAuthorize("hasAuthority('admin:write')")
    public ResponseEntity<Map<String, String>> unlockUserAccount(@PathVariable("userId") UUID userId) {
        if (!userRepository.existsById(userId)) {
            throw SecurityDomainException.userNotFound(userId.toString());
        }
        loginAttemptService.unlockAccount(userId);
        return ResponseEntity.ok(Map.of(
                "message", "User account unlocked and failed login attempt counter reset.",
                "userId", userId.toString()
        ));
    }

    @PostMapping("/users/{userId}/revoke-sessions")
    @PreAuthorize("hasAuthority('admin:write')")
    public ResponseEntity<Map<String, Object>> revokeUserSessions(@PathVariable("userId") UUID userId) {
        if (!userRepository.existsById(userId)) {
            throw SecurityDomainException.userNotFound(userId.toString());
        }
        int revoked = tokenRevocationService.revokeAllRefreshTokensForUser(userId);
        return ResponseEntity.ok(Map.of(
                "message", "All active refresh tokens revoked for user.",
                "userId", userId.toString(),
                "revokedRefreshTokens", revoked
        ));
    }

    @GetMapping("/audit-summary")
    @PreAuthorize("hasAuthority('audit:read')")
    public ResponseEntity<Map<String, Object>> getSecurityAuditSummary() {
        return ResponseEntity.ok(Map.of(
                "totalUsers", userRepository.count(),
                "totalRefreshTokenRecords", refreshTokenRepository.count(),
                "activeBlacklistedAccessTokens", tokenBlacklistRepository.count()
        ));
    }

    public record UpdateRoleRequest(@NotNull(message = "Role is required") Role role) {
    }
}
