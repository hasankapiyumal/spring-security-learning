package com.hasanka.security.common.exception;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.Builder;
import lombok.Getter;

import java.time.Instant;
import java.util.Map;

/**
 * Standardized JSON error payload returned across BOTH the Spring Security filter chain
 * (401 Unauthorized / 403 Forbidden) and Spring MVC controllers (400 / 404 / 409 / 423 / 500).
 *
 * <p>Returning a consistent error schema prevents accidentally leaking framework defaults,
 * stack traces, or internal class names to attackers while giving legitimate API consumers
 * machine-readable error codes.
 */
@Getter
@Builder
@JsonInclude(JsonInclude.Include.NON_NULL)
public class ApiError {

    private final Instant timestamp;
    private final int status;
    private final String error;
    private final String code;
    private final String message;
    private final String path;
    private final Map<String, String> fieldErrors;

    public static ApiError of(int status, String error, String code, String message, String path) {
        return ApiError.builder()
                .timestamp(Instant.now())
                .status(status)
                .error(error)
                .code(code)
                .message(message)
                .path(path)
                .build();
    }
}
