package com.autoauth.config;

import com.autoauth.controller.CsrfController;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "autoauth.csrf", name = "enabled", havingValue = "true", matchIfMissing = true)
class AutoAuthCsrfConfiguration {
    @Bean
    @ConditionalOnMissingBean
    AutoAuthCsrfCustomizer autoAuthCsrfCustomizer(AutoAuthProperties properties) {
        return new AutoAuthCsrfCustomizer(properties);
    }

    @Bean
    @ConditionalOnMissingBean
    CsrfController csrfController() { return new CsrfController(); }
}
