package com.hasanka.security.auth.dto;

import jakarta.validation.constraints.NotBlank;

/**
 * Request payload for {@code POST /api/v1/auth/refresh} to exchange a valid opaque
 * refresh token for a rotated refresh token + fresh short-lived access JWT.
 */
public record RefreshTokenRequest(
        @NotBlank(message = "Refresh token is required")
        String refreshToken
) {
}
