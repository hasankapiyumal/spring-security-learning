package com.hasanka.security.auth.dto;

/**
 * Optional request body for {@code POST /api/v1/auth/logout}.
 * Including {@code refreshToken} revokes both the current Access JWT (via JTI blacklist)
 * and the specified Refresh Token in one call.
 */
public record LogoutRequest(
        String refreshToken
) {
}
