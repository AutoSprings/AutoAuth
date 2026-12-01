package com.autoauth.aop;

import com.autoauth.annotation.RequiresRole;
import com.autoauth.model.AutoAuthUser;
import org.aopalliance.intercept.*;
import org.springframework.aop.support.AopUtils;
import org.springframework.aop.support.StaticMethodMatcherPointcutAdvisor;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;

/** Proxy-based role enforcement with method rules overriding class rules. */
public class RoleAspect extends StaticMethodMatcherPointcutAdvisor implements MethodInterceptor {
    private final boolean useSpringAuthorities;

    public RoleAspect() { this(false); }

    /**
     * Creates an advisor for either AutoAuth identities or roles from Spring Security.
     *
     * @param useSpringAuthorities whether to read ROLE_ authorities from a Spring authentication
     */
    public RoleAspect(boolean useSpringAuthorities) {
        this.useSpringAuthorities = useSpringAuthorities;
        setAdvice(this);
    }

    @Override
    public boolean matches(Method method, Class<?> targetClass) { return RoleRuleResolver.resolve(method, targetClass) != null; }

    @Override
    public Object invoke(MethodInvocation invocation) throws Throwable {
        Class<?> targetClass = AopUtils.getTargetClass(invocation.getThis());
        RequiresRole rule = RoleRuleResolver.resolve(invocation.getMethod(), targetClass);
        if (rule != null) {
            if (rule.value().length == 0) throw new AccessDeniedException("Empty role requirement");
            List<String> required;
            try {
                required = Arrays.stream(rule.value()).map(AutoAuthUser::canonicalRole).toList();
            } catch (IllegalArgumentException exception) {
                throw new AccessDeniedException("Invalid role requirement", exception);
            }
            List<String> actual = currentRoles();
            boolean allowed = rule.requireAll() ? actual.containsAll(required) : required.stream().anyMatch(actual::contains);
            if (!allowed) throw new AccessDeniedException("Required role is missing");
        }
        return invocation.proceed();
    }

    private List<String> currentRoles() {
        var authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) return List.of();
        if (!useSpringAuthorities) {
            return authentication.getPrincipal() instanceof AutoAuthUser user ? user.roles() : List.of();
        }
        return authentication.getAuthorities().stream().map(GrantedAuthority::getAuthority)
                .filter(authority -> authority != null && authority.startsWith("ROLE_"))
                .map(authority -> authority.substring("ROLE_".length()))
                .toList();
    }
}
