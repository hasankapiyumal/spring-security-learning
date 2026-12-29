package com.hasanka.security.security.handler;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.hasanka.security.common.exception.ApiError;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

import java.io.IOException;

/**
 * Invoked by Spring Security when an <b>authenticated</b> user lacks the required role or
 * permission to access a resource (HTTP 403 Forbidden).
 *
 * <h3>Educational Distinction: 401 vs. 403</h3>
 * <ul>
 *   <li><b>401 Unauthorized</b> ({@link CustomAuthenticationEntryPoint}): "Who are you?" — Missing,
 *       expired, tampered, or revoked credentials.</li>
 *   <li><b>403 Forbidden</b> ({@link CustomAccessDeniedHandler}): "I know who you are, but you do
 *       not have permission to perform this action."</li>
 * </ul>
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class CustomAccessDeniedHandler implements AccessDeniedHandler {

    private final ObjectMapper objectMapper;

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException
    ) throws IOException {

        log.debug("403 Forbidden on {} {} -> {}", request.getMethod(), request.getRequestURI(), accessDeniedException.getMessage());

        ApiError body = ApiError.of(
                HttpStatus.FORBIDDEN.value(),
                HttpStatus.FORBIDDEN.getReasonPhrase(),
                "AUTH_ACCESS_DENIED",
                "You do not have the required role or permission to access this resource.",
                request.getRequestURI()
        );

        response.setStatus(HttpStatus.FORBIDDEN.value());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        objectMapper.writeValue(response.getOutputStream(), body);
    }
}
