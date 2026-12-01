package com.autoauth.config;

import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;

/** Configures the cookie and header used by AutoAuth's CSRF bootstrap and Swagger UI. */
public final class AutoAuthCsrfCustomizer implements Customizer<CsrfConfigurer<HttpSecurity>> {
    private final AutoAuthProperties properties;

    /**
     * Creates a CSRF customizer for an application-owned security chain.
     *
     * @param properties cookie security and SameSite settings
     */
    public AutoAuthCsrfCustomizer(AutoAuthProperties properties) {
        this.properties = properties;
    }

    @Override
    public void customize(CsrfConfigurer<HttpSecurity> csrf) {
        var repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieCustomizer(cookie -> cookie.secure(properties.isCookieSecure())
                .sameSite(properties.getCookieSameSite()).path("/"));
        var handler = new CsrfTokenRequestAttributeHandler();
        handler.setCsrfRequestAttributeName(null);
        csrf.csrfTokenRepository(repository).csrfTokenRequestHandler(handler);
    }
}
