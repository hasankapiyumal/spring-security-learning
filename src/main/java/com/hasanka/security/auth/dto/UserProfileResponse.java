package com.hasanka.security.auth.dto;

import com.hasanka.security.domain.entity.AuthProvider;
import com.hasanka.security.domain.entity.Role;
import com.hasanka.security.domain.entity.User;
import com.hasanka.security.security.CustomUserDetails;
import org.springframework.security.core.GrantedAuthority;

import java.util.List;
import java.util.UUID;

/**
 * Safe public projection of a {@link User} returned in API responses.
 *
 * <p><b>Never return JPA {@link User} entities directly from controllers!</b> Doing so risks
 * accidentally serializing password hashes, internal lock metadata, or triggering lazy-loading errors.
 */
public record UserProfileResponse(
        UUID id,
        String firstName,
        String lastName,
        String email,
        Role role,
        AuthProvider authProvider,
        List<String> authorities,
        boolean enabled,
        boolean accountNonLocked
) {

    public static UserProfileResponse from(User user) {
        List<String> authorities = user.getRole().toGrantedAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return new UserProfileResponse(
                user.getId(),
                user.getFirstName(),
                user.getLastName(),
                user.getEmail(),
                user.getRole(),
                user.getAuthProvider(),
                authorities,
                user.isEnabled(),
                user.isAccountNonLocked()
        );
    }

    public static UserProfileResponse from(CustomUserDetails userDetails) {
        List<String> authorities = userDetails.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .toList();
        return new UserProfileResponse(
                userDetails.getUserId(),
                userDetails.getFirstName(),
                userDetails.getLastName(),
                userDetails.getEmail(),
                userDetails.getRole(),
                userDetails.getAuthProvider(),
                authorities,
                userDetails.isEnabled(),
                userDetails.isAccountNonLocked()
        );
    }
}
