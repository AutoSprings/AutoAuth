package com.autoauth.config;

import com.autoauth.annotation.RequiresRole;
import com.autoauth.aop.RoleAspect;
import com.autoauth.controller.CsrfController;
import com.autoauth.filter.JwtAuthenticationFilter;
import com.autoauth.jwt.JwtCookies;
import com.autoauth.jwt.JwtGenerator;
import com.autoauth.jwt.JwtKeyProvider;
import com.autoauth.jwt.JwtValidator;
import io.swagger.v3.oas.models.OpenAPI;
import org.junit.jupiter.api.Test;
import org.springdoc.core.properties.SwaggerUiConfigProperties;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.FilteredClassLoader;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.security.test.web.servlet.setup.SecurityMockMvcConfigurers.springSecurity;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

public class OptionalFeaturesTest {
    private final WebApplicationContextRunner runner = new WebApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(AutoAuthAutoConfiguration.class))
            .withPropertyValues("autoauth.jwt.enabled=false");

    @Test
    void applicationChainCanUseCsrfSwaggerAndRolesWithoutJwtOrRsaKeys() {
        runner.withClassLoader(new FilteredClassLoader("io.jsonwebtoken"))
                .withUserConfiguration(ApplicationSecurity.class)
                .withBean(AdminRoutes.class)
                .withPropertyValues("autoauth.allowed-origins[0]=https://app.example")
                .withUserConfiguration(SwaggerProperties.class)
                .withBean(OpenAPI.class)
                .run(context -> {
                    assertThat(context).hasNotFailed().hasSingleBean(CsrfController.class)
                            .hasSingleBean(RoleAspect.class).hasSingleBean(SecurityFilterChain.class)
                            .doesNotHaveBean(JwtKeyProvider.class).doesNotHaveBean(JwtValidator.class)
                            .doesNotHaveBean(JwtGenerator.class).doesNotHaveBean(JwtCookies.class)
                            .doesNotHaveBean("autoAuthDocumentSecurity");
                    assertThat(context.getBean(OpenAPI.class).getComponents()).isNull();
                    assertThat(context.getBean(SwaggerUiConfigProperties.class).getCsrf().isEnabled()).isTrue();
                    assertThat(context.getBean(SecurityFilterChain.class).getFilters())
                            .noneMatch(JwtAuthenticationFilter.class::isInstance);

                    var mvc = MockMvcBuilders.webAppContextSetup(context).apply(springSecurity()).build();
                    mvc.perform(options("/admin").header("Origin", "https://app.example")
                                    .header("Access-Control-Request-Method", "POST"))
                            .andExpect(status().isOk())
                            .andExpect(header().string("Access-Control-Allow-Origin", "https://app.example"))
                            .andExpect(header().string("Access-Control-Allow-Credentials", "true"));
                    var bootstrap = mvc.perform(get("/autoauth/csrf")).andExpect(status().isOk())
                            .andExpect(jsonPath("$.headerName").value("X-XSRF-TOKEN")).andReturn();
                    var csrf = bootstrap.getResponse().getCookie("XSRF-TOKEN");
                    assertThat(csrf).isNotNull();
                    mvc.perform(post("/admin").with(authentication(user("ROLE_Admin"))))
                            .andExpect(status().isForbidden());
                    mvc.perform(post("/admin").with(authentication(user("SCOPE_Admin")))
                                    .cookie(csrf).header("X-XSRF-TOKEN", csrf.getValue()))
                            .andExpect(status().isForbidden());
                    mvc.perform(post("/admin").with(authentication(user("ROLE_Admin")))
                                    .cookie(csrf).header("X-XSRF-TOKEN", csrf.getValue()))
                            .andExpect(status().isOk()).andExpect(content().string("updated"));
                });
    }

    @Test
    void swaggerAndCsrfCanBeEnabledSeparately() {
        runner.withPropertyValues("autoauth.csrf.enabled=false", "autoauth.roles.enabled=false", "autoauth.cors.enabled=false")
                .withUserConfiguration(SwaggerProperties.class)
                .run(context -> {
                    assertThat(context).hasNotFailed().doesNotHaveBean(CsrfController.class)
                            .doesNotHaveBean(AutoAuthCsrfCustomizer.class).doesNotHaveBean(AutoAuthCorsCustomizer.class)
                            .doesNotHaveBean(RoleAspect.class)
                            .hasBean("autoAuthOperationSecurity");
                    assertThat(context.getBean(SwaggerUiConfigProperties.class).getCsrf().isEnabled()).isFalse();
                });

        runner.withClassLoader(new FilteredClassLoader("org.springdoc", "io.swagger", "io.jsonwebtoken"))
                .withPropertyValues("autoauth.swagger.enabled=false", "autoauth.roles.enabled=false")
                .run(context -> assertThat(context).hasNotFailed().hasSingleBean(CsrfController.class)
                        .hasSingleBean(AutoAuthCsrfCustomizer.class).doesNotHaveBean("autoAuthOperationSecurity"));
    }

    @Test
    void disablingRoleAdviceWithProtectedMethodsFailsClosed() {
        runner.withPropertyValues("autoauth.roles.enabled=false")
                .withBean(AdminRoutes.class)
                .run(context -> assertThat(context).hasFailed()
                        .getFailure().hasStackTraceContaining("no AutoAuth role advisor protects this bean"));
    }

    private static UsernamePasswordAuthenticationToken user(String authority) {
        return UsernamePasswordAuthenticationToken.authenticated("keycloak-user", null,
                List.of(new SimpleGrantedAuthority(authority)));
    }

    @Configuration(proxyBeanMethods = false)
    @EnableWebMvc
    @EnableWebSecurity
    static class ApplicationSecurity {
        @Bean
        SecurityFilterChain applicationChain(HttpSecurity http, AutoAuthCsrfCustomizer csrf,
                                             AutoAuthCorsCustomizer cors) throws Exception {
            return http.csrf(csrf).cors(cors)
                    .authorizeHttpRequests(auth -> auth.requestMatchers("/autoauth/csrf").permitAll()
                            .anyRequest().authenticated())
                    .build();
        }
    }

    @Configuration(proxyBeanMethods = false)
    static class SwaggerProperties {
        @Bean
        SwaggerUiConfigProperties swaggerUiConfigProperties() { return new SwaggerUiConfigProperties(); }
    }

    @RestController
    public static class AdminRoutes {
        @RequiresRole("Admin")
        @PostMapping("/admin")
        public String update() { return "updated"; }
    }
}
