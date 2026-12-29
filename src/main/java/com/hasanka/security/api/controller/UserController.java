package com.hasanka.security.api.controller;

import com.hasanka.security.auth.dto.UserProfileResponse;
import com.hasanka.security.common.exception.SecurityDomainException;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.CustomUserDetails;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PostAuthorize;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

/**
 * Demonstrates authenticated user endpoints, fine-grained permission checks, and BOTH styles of
 * Method-Level Security for <b>Object-Level Ownership Authorization (IDOR / BOLA prevention)</b>:
 * <ul>
 *   <li>{@code @PreAuthorize}: Evaluates BEFORE the method runs (when the ownership key is already
 *       present in the method arguments, e.g., {@code #email}).</li>
 *   <li>{@code @PostAuthorize}: Evaluates AFTER the method fetches the record (when the caller only
 *       passes an opaque {@code UUID} and ownership can only be verified against {@code returnObject}).</li>
 * </ul>
 */
@RestController
@RequestMapping("/api/v1/users")
@RequiredArgsConstructor
public class UserController {

    private final UserRepository userRepository;

    /**
     * Accessible to any authenticated user holding the {@code user:read} authority
     * (USER, MANAGER, and ADMIN).
     */
    @GetMapping("/profile")
    @PreAuthorize("hasAuthority('user:read')")
    public ResponseEntity<UserProfileResponse> getMyProfile(
            @AuthenticationPrincipal CustomUserDetails currentUser
    ) {
        return ResponseEntity.ok(UserProfileResponse.from(currentUser));
    }

    /**
     * Demonstrates {@code @PreAuthorize} SpEL Ownership Authorization (OWASP API1: BOLA/IDOR defense).
     * Runs BEFORE the database query executes.
     */
    @GetMapping("/by-email/{email}")
    @PreAuthorize("#email.equalsIgnoreCase(authentication.name) or hasRole('ADMIN')")
    public ResponseEntity<UserProfileResponse> getUserByEmail(@PathVariable("email") String email) {
        return userRepository.findByEmailIgnoreCase(email)
                .map(UserProfileResponse::from)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> SecurityDomainException.userNotFound(email));
    }

    /**
     * Demonstrates {@code @PostAuthorize} SpEL Ownership Authorization.
     *
     * <p>When a request arrives with only a {@code UUID}, we don't know who owns that record until
     * we load it. {@code @PostAuthorize} inspects {@code returnObject} AFTER retrieval and aborts
     * with HTTP 403 Forbidden if the record's email does not match {@code authentication.name}
     * (unless the caller is an {@code ADMIN}).
     */
    @GetMapping("/{userId}")
    @PreAuthorize("hasAuthority('user:read')")
    @PostAuthorize("returnObject.body.email.equalsIgnoreCase(authentication.name) or hasRole('ADMIN')")
    public ResponseEntity<UserProfileResponse> getUserById(@PathVariable("userId") UUID userId) {
        return userRepository.findById(userId)
                .map(UserProfileResponse::from)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> SecurityDomainException.userNotFound(userId.toString()));
    }
}
