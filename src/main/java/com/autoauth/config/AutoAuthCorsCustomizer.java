package com.autoauth.config;

import java.util.List;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.CorsConfigurer;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

/** Applies AutoAuth's origin allowlist to an application-owned security chain. */
public final class AutoAuthCorsCustomizer implements Customizer<CorsConfigurer<HttpSecurity>> {
    private final AutoAuthProperties properties;
    private final boolean allowCredentials;

    /**
     * Creates a customizer for an application-owned security chain.
     *
     * @param properties configured frontend origins
     * @param allowCredentials whether browsers may send cookies and other credentials
     */
    public AutoAuthCorsCustomizer(AutoAuthProperties properties, boolean allowCredentials) {
        this.properties = properties;
        this.allowCredentials = allowCredentials;
    }

    @Override
    public void customize(CorsConfigurer<HttpSecurity> cors) {
        var config = new CorsConfiguration();
        config.setAllowedOrigins(properties.getAllowedOrigins());
        config.setAllowedMethods(List.of("GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"));
        config.setAllowedHeaders(List.of("Authorization", "Content-Type", "X-XSRF-TOKEN"));
        config.setAllowCredentials(allowCredentials);
        var source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", config);
        cors.configurationSource(source);
    }
}
