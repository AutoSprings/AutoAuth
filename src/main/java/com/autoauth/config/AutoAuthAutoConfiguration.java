package com.autoauth.config;

import com.autoauth.aop.RoleAspect;
import com.autoauth.aop.RoleProtectionValidator;
import org.springframework.beans.factory.config.ConfigurableListableBeanFactory;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.*;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.*;
import org.springframework.core.env.Environment;

@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@ConditionalOnProperty(prefix = "autoauth", name = "enabled", havingValue = "true", matchIfMissing = true)
@EnableConfigurationProperties(AutoAuthProperties.class)
@Import({AutoAuthJwtConfiguration.class, AutoAuthCsrfConfiguration.class, AutoAuthSwaggerConfig.class})
public class AutoAuthAutoConfiguration {
    @Bean
    public static RoleProtectionValidator roleProtectionValidator(ConfigurableListableBeanFactory beanFactory) {
        return new RoleProtectionValidator(beanFactory);
    }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "autoauth.cors", name = "enabled", havingValue = "true", matchIfMissing = true)
    AutoAuthCorsCustomizer autoAuthCorsCustomizer(AutoAuthProperties properties, Environment environment) {
        boolean jwtEnabled = environment.getProperty("autoauth.jwt.enabled", Boolean.class, true);
        boolean allowCredentials = environment.getProperty("autoauth.cors.allow-credentials", Boolean.class,
                !jwtEnabled || properties.isCookieEnabled());
        return new AutoAuthCorsCustomizer(properties, allowCredentials);
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnProperty(prefix = "autoauth.roles", name = "enabled", havingValue = "true", matchIfMissing = true)
    @EnableAspectJAutoProxy
    static class RoleConfiguration {
        @Bean
        @ConditionalOnMissingBean
        RoleAspect roleAspect(Environment environment) {
            boolean jwtEnabled = environment.getProperty("autoauth.jwt.enabled", Boolean.class, true);
            return new RoleAspect(!jwtEnabled);
        }
    }
}
