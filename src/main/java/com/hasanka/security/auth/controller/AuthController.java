package com.hasanka.security.auth.controller;

import com.hasanka.security.auth.dto.*;
import com.hasanka.security.auth.service.AuthService;
import com.hasanka.security.security.CustomUserDetails;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * REST Controller exposing all authentication & session lifecycle endpoints under {@code /api/v1/auth}.
 *
 * <h3>Endpoint Security Matrix</h3>
 * <ul>
 *   <li>{@code POST /register}, {@code POST /login}, {@code POST /refresh}: <b>Public</b> (permitAll in SecurityConfig)</li>
 *   <li>{@code POST /logout}, {@code POST /logout-all}, {@code POST /change-password}, {@code GET /me}:
 *       <b>Authenticated</b> (requires valid non-revoked Bearer JWT)</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {

    private final AuthService authService;

    @PostMapping("/register")
    public ResponseEntity<AuthResponse> register(@Valid @RequestBody RegisterRequest request) {
        AuthResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    @PostMapping("/login")
    public ResponseEntity<AuthResponse> login(@Valid @RequestBody LoginRequest request) {
        return ResponseEntity.ok(authService.login(request));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthResponse> refresh(@Valid @RequestBody RefreshTokenRequest request) {
        return ResponseEntity.ok(authService.refresh(request));
    }

    /**
     * Logs out the current session: immediately blacklists the Bearer Access JWT and revokes the
     * optional Refresh Token passed in the body.
     */
    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader,
            @RequestBody(required = false) LogoutRequest request
    ) {
        authService.logout(authHeader, request);
        return ResponseEntity.ok(Map.of("message", "Logged out successfully. Access token has been revoked."));
    }

    /**
     * Revokes every active refresh token across all devices and blacklists the current Access JWT.
     */
    @PostMapping("/logout-all")
    public ResponseEntity<Map<String, Object>> logoutAllDevices(
            @AuthenticationPrincipal CustomUserDetails currentUser,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader
    ) {
        int revokedSessions = authService.logoutAllDevices(currentUser, authHeader);
        return ResponseEntity.ok(Map.of(
                "message", "Logged out from all devices successfully.",
                "revokedRefreshTokens", revokedSessions
        ));
    }

    @PostMapping("/change-password")
    public ResponseEntity<Map<String, String>> changePassword(
            @AuthenticationPrincipal CustomUserDetails currentUser,
            @Valid @RequestBody ChangePasswordRequest request,
            @RequestHeader(value = HttpHeaders.AUTHORIZATION, required = false) String authHeader
    ) {
        authService.changePassword(currentUser, request, authHeader);
        return ResponseEntity.ok(Map.of(
                "message", "Password updated successfully. All existing sessions have been invalidated; please log in again."
        ));
    }

    /**
     * Returns the currently authenticated user's profile directly from {@code @AuthenticationPrincipal}.
     *
     * <p><b>Learning Note:</b> {@code @AuthenticationPrincipal} extracts the {@link CustomUserDetails}
     * object that {@code JwtAuthenticationFilter} placed inside {@code SecurityContextHolder}.
     */
    @GetMapping("/me")
    public ResponseEntity<UserProfileResponse> me(@AuthenticationPrincipal CustomUserDetails currentUser) {
        return ResponseEntity.ok(UserProfileResponse.from(currentUser));
    }
}
