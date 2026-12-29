package com.hasanka.security.security.jwt;

import com.hasanka.security.auth.dto.AuthResponse;
import com.hasanka.security.auth.dto.UserProfileResponse;
import com.hasanka.security.common.exception.SecurityDomainException;
import com.hasanka.security.domain.entity.RefreshToken;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.domain.repository.RefreshTokenRepository;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.CustomUserDetails;
import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.UUID;

/**
 * Focused service responsible solely for minting an Access JWT + persisted hashed Refresh Token
 * pair for an already-authenticated {@link User}.
 *
 * <p>Shared cleanly by both {@code AuthService} (local password login/registration) and
 * {@code OAuth2AuthenticationSuccessHandler} (federated OAuth 2.0 / OIDC login) without
 * creating any circular dependency on {@code AuthenticationManager}.
 */
@Service
@RequiredArgsConstructor
public class TokenIssuanceService {

    private final JwtService jwtService;
    private final UserRepository userRepository;
    private final RefreshTokenRepository refreshTokenRepository;

    @Transactional
    public AuthResponse issueTokenPair(User user, UUID tokenFamily) {
        CustomUserDetails userDetails = new CustomUserDetails(user);
        String accessToken = jwtService.generateAccessToken(userDetails);

        String rawRefreshToken = jwtService.generateOpaqueRefreshToken();
        String refreshTokenHash = jwtService.hashRefreshToken(rawRefreshToken);

        RefreshToken refreshTokenEntity = RefreshToken.builder()
                .tokenHash(refreshTokenHash)
                .tokenFamily(tokenFamily)
                .user(user)
                .expiresAt(Instant.now().plusMillis(jwtService.getRefreshTokenExpirationMs()))
                .revoked(false)
                .build();
        refreshTokenRepository.save(refreshTokenEntity);

        return AuthResponse.bearer(
                accessToken,
                jwtService.getAccessTokenExpirationSeconds(),
                rawRefreshToken,
                UserProfileResponse.from(user)
        );
    }

    @Transactional
    public AuthResponse issueTokenPairForEmail(String email) {
        User user = userRepository.findByEmailIgnoreCase(email)
                .orElseThrow(() -> SecurityDomainException.userNotFound(email));
        return issueTokenPair(user, UUID.randomUUID());
    }
}
