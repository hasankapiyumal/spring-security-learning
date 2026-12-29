package com.hasanka.security.auth.dto;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

/**
 * Validated request payload for {@code POST /api/v1/auth/register}.
 *
 * <h3>Security Notice: Mass Assignment Prevention</h3>
 * <p>Notice this DTO intentionally does <b>NOT</b> include a {@code role} or {@code enabled} field.
 * Never bind a JPA entity directly to a {@code @RequestBody} — otherwise an attacker could send
 * {@code "role": "ADMIN"} during public registration and gain full privileges!
 */
public record RegisterRequest(

        @NotBlank(message = "First name is required")
        @Size(min = 2, max = 80, message = "First name must be between 2 and 80 characters")
        String firstName,

        @NotBlank(message = "Last name is required")
        @Size(min = 2, max = 80, message = "Last name must be between 2 and 80 characters")
        String lastName,

        @NotBlank(message = "Email is required")
        @Email(message = "Email must be a valid email address")
        @Size(max = 160, message = "Email must not exceed 160 characters")
        String email,

        @NotBlank(message = "Password is required")
        @Size(min = 8, max = 128, message = "Password must be between 8 and 128 characters")
        // Argon2id supports long passphrases (up to 128 chars per NIST SP 800-63B) without BCrypt's 72-byte truncation!
        @Pattern(
                regexp = "^(?=.*[a-z])(?=.*[A-Z])(?=.*\\d)(?=.*[@$!%*?&.#^()_+=\\-]).+$",
                message = "Password must include uppercase, lowercase, a digit, and a special character"
        )
        String password
) {
}
