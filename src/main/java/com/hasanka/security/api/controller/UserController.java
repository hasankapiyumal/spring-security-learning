package com.hasanka.security.api.controller;

import com.hasanka.security.auth.dto.UserProfileResponse;
import com.hasanka.security.common.exception.SecurityDomainException;
import com.hasanka.security.domain.repository.UserRepository;
import com.hasanka.security.security.CustomUserDetails;
import lombok.RequiredArgsConstructor;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Demonstrates authenticated user endpoints, fine-grained permission checks, and
 * <b>Resource Ownership Authorization (IDOR / BOLA prevention)</b> using Spring Expression
 * Language (SpEL) in {@code @PreAuthorize}.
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
     * Demonstrates <b>Object-Level Ownership Authorization</b> (defending against OWASP API1:
     * Broken Object Level Authorization / IDOR).
     *
     * <p>SpEL evaluates BEFORE the method executes:
     * <ul>
     *   <li>A normal {@code USER} can ONLY fetch their own record ({@code #email == authentication.name}).</li>
     *   <li>If {@code user@example.com} tries to request {@code /by-email/admin@example.com},
     *       Spring Security immediately aborts with HTTP 403 Forbidden!</li>
     *   <li>An {@code ADMIN} bypasses the self-check via {@code or hasRole('ADMIN')}.</li>
     * </ul>
     */
    @GetMapping("/by-email/{email}")
    @PreAuthorize("#email.equalsIgnoreCase(authentication.name) or hasRole('ADMIN')")
    public ResponseEntity<UserProfileResponse> getUserByEmail(@PathVariable("email") String email) {
        return userRepository.findByEmailIgnoreCase(email)
                .map(UserProfileResponse::from)
                .map(ResponseEntity::ok)
                .orElseThrow(() -> SecurityDomainException.userNotFound(email));
    }
}
