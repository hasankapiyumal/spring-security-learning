package com.hasanka.security.security.csrf;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.csrf.CsrfTokenRequestHandler;
import org.springframework.security.web.csrf.XorCsrfTokenRequestAttributeHandler;
import org.springframework.util.StringUtils;

import java.util.function.Supplier;

/**
 * Official Spring Security 6 SPA CSRF Token Request Handler combining:
 * <ul>
 *   <li><b>BREACH Attack Protection:</b> Uses {@link XorCsrfTokenRequestAttributeHandler} to
 *       XOR-mask tokens rendered into HTML forms / request parameters.</li>
 *   <li><b>SPA Double-Submit Cookie Compatibility:</b> Uses {@link CsrfTokenRequestAttributeHandler}
 *       when a JavaScript frontend reads the {@code XSRF-TOKEN} cookie and sends it back in the
 *       {@code X-XSRF-TOKEN} HTTP header.</li>
 * </ul>
 *
 * <p>Reference: Spring Security 6 Official Documentation — "Single-Page Applications (CSRF)".
 */
public final class SpaCsrfTokenRequestHandler extends CsrfTokenRequestAttributeHandler {

    private final CsrfTokenRequestHandler delegate = new XorCsrfTokenRequestAttributeHandler();

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            Supplier<CsrfToken> csrfToken
    ) {
        // Always use XorCsrfTokenRequestAttributeHandler to provide BREACH protection for
        // the CsrfToken when it is rendered in the response body.
        this.delegate.handle(request, response, csrfToken);
    }

    @Override
    public String resolveCsrfTokenValue(HttpServletRequest request, CsrfToken csrfToken) {
        // If the request contains the CSRF header (e.g., X-XSRF-TOKEN from an SPA reading the cookie),
        // resolve it as a raw token; otherwise use the XOR-unmasking delegate for form parameters.
        if (StringUtils.hasText(request.getHeader(csrfToken.getHeaderName()))) {
            return super.resolveCsrfTokenValue(request, csrfToken);
        }
        return this.delegate.resolveCsrfTokenValue(request, csrfToken);
    }
}
