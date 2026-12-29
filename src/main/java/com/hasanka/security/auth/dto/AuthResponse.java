package com.hasanka.security.auth.dto;

/**
 * Standard OAuth2-style token response returned upon registration, login, and token refresh.
 */
public record AuthResponse(
        String tokenType,
        String accessToken,
        long expiresInSeconds,
        String refreshToken,
        UserProfileResponse user
) {

    public static AuthResponse bearer(
            String accessToken,
            long expiresInSeconds,
            String refreshToken,
            UserProfileResponse user
    ) {
        return new AuthResponse("Bearer", accessToken, expiresInSeconds, refreshToken, user);
    }
}
