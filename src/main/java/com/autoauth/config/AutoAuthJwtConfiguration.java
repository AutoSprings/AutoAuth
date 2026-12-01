package com.autoauth.config;

import com.autoauth.jwt.*;
import java.time.Clock;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;

@Configuration(proxyBeanMethods = false)
@ConditionalOnProperty(prefix = "autoauth.jwt", name = "enabled", havingValue = "true", matchIfMissing = true)
@Import(SecurityFilterChainConfig.class)
class AutoAuthJwtConfiguration {
    @Bean
    @ConditionalOnMissingBean
    public JwtKeyProvider jwtKeyProvider(AutoAuthProperties properties) { return new JwtKeyProvider(properties); }

    @Bean
    @ConditionalOnMissingBean
    public Clock autoAuthClock() { return Clock.systemUTC(); }

    @Bean
    @ConditionalOnMissingBean
    @ConditionalOnProperty(prefix = "autoauth", name = "private-key")
    public JwtGenerator jwtGenerator(JwtKeyProvider keys, AutoAuthProperties properties, Clock clock) {
        return new JwtGenerator(keys, properties, clock);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtValidator jwtValidator(JwtKeyProvider keys, AutoAuthProperties properties, Clock clock) {
        return new JwtValidator(keys, properties, clock);
    }

    @Bean
    @ConditionalOnMissingBean
    public JwtCookies jwtCookies(AutoAuthProperties properties) { return new JwtCookies(properties); }
}
