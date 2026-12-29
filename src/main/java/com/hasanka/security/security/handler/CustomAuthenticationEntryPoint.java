package com.hasanka.security.security.handler;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hasanka.security.common.exception.ApiError;
import com.hasanka.security.security.jwt.JwtAuthenticationFilter;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Invoked by Spring Security's {@code ExceptionTranslationFilter} whenever an
 * <b>unauthenticated</b> client attempts to access a protected resource (HTTP 401 Unauthorized).
 *
 * <h3>Why Customize {@code AuthenticationEntryPoint}?</h3>
 * <p>By default, Spring Security either redirects to an HTML login page (bad for REST APIs)
 * or returns an empty/inconsistent 401 body. Because authentication failures occur inside the
 * Servlet Filter Chain <em>before</em> Spring MVC's {@code @RestControllerAdvice} runs,
 * implementing {@link AuthenticationEntryPoint} ensures our REST API always emits our standard
 * {@link ApiError} JSON contract.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CustomAuthenticationEntryPoint implements AuthenticationEntryPoint {

    private final ObjectMapper objectMapper;

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authException
    ) throws IOException {

        String errorCode = (String) request.getAttribute(JwtAuthenticationFilter.AUTH_ERROR_CODE_ATTR);
        String errorMessage = (String) request.getAttribute(JwtAuthenticationFilter.AUTH_ERROR_MESSAGE_ATTR);

        if (errorCode == null) {
            errorCode = "AUTH_UNAUTHORIZED";
        }
        if (errorMessage == null) {
            errorMessage = "Authentication is required to access this resource.";
        }

        log.debug("401 Unauthorized on {} {} -> {}: {}", request.getMethod(), request.getRequestURI(), errorCode, errorMessage);

        ApiError body = ApiError.of(
                HttpStatus.UNAUTHORIZED.value(),
                HttpStatus.UNAUTHORIZED.getReasonPhrase(),
                errorCode,
                errorMessage,
                request.getRequestURI()
        );

        response.setStatus(HttpStatus.UNAUTHORIZED.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), body);
    }
}
