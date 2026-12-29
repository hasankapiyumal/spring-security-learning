package com.hasanka.security.common.exception;

import lombok.Getter;
import org.springframework.http.HttpStatus;

/**
 * Base runtime exception for domain-specific security and authentication failures.
 * Mapped cleanly to {@link ApiError} responses in {@code GlobalExceptionHandler}.
 */
@Getter
public class SecurityDomainException extends RuntimeException {

    private final HttpStatus status;
    private final String errorCode;

    public SecurityDomainException(HttpStatus status, String errorCode, String message) {
        super(message);
        this.status = status;
        this.errorCode = errorCode;
    }

    public static SecurityDomainException duplicateEmail(String email) {
        return new SecurityDomainException(
                HttpStatus.CONFLICT,
                "AUTH_EMAIL_ALREADY_EXISTS",
                "An account with email '" + email + "' already exists."
        );
    }

    public static SecurityDomainException invalidToken(String message) {
        return new SecurityDomainException(
                HttpStatus.UNAUTHORIZED,
                "AUTH_INVALID_TOKEN",
                message
        );
    }

    public static SecurityDomainException tokenReuseDetected() {
        return new SecurityDomainException(
                HttpStatus.UNAUTHORIZED,
                "AUTH_TOKEN_REUSE_DETECTED",
                "Refresh token reuse detected. All sessions in this family have been revoked for your security. Please log in again."
        );
    }

    public static SecurityDomainException accountLocked(long remainingMinutes) {
        return new SecurityDomainException(
                HttpStatus.LOCKED,
                "AUTH_ACCOUNT_LOCKED",
                "Account is temporarily locked due to too many failed login attempts. Try again in "
                        + Math.max(1, remainingMinutes) + " minute(s)."
        );
    }

    public static SecurityDomainException invalidCurrentPassword() {
        return new SecurityDomainException(
                HttpStatus.BAD_REQUEST,
                "AUTH_INVALID_CURRENT_PASSWORD",
                "The current password provided is incorrect."
        );
    }

    public static SecurityDomainException userNotFound(String identifier) {
        return new SecurityDomainException(
                HttpStatus.NOT_FOUND,
                "USER_NOT_FOUND",
                "User not found: " + identifier
        );
    }
}
