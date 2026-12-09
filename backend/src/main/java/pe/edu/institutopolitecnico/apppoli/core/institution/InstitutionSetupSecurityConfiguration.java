
package pe.edu.institutopolitecnico.apppoli.core.institution;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;

import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;

import org.springframework.security.authentication
        .UsernamePasswordAuthenticationToken;

import org.springframework.security.config.annotation.web.builders
        .HttpSecurity;

import org.springframework.security.config.http.SessionCreationPolicy;

import org.springframework.security.core.authority
        .SimpleGrantedAuthority;

import org.springframework.security.core.context.SecurityContextHolder;

import org.springframework.security.web.SecurityFilterChain;

import org.springframework.security.web.authentication
        .AnonymousAuthenticationFilter;

import org.springframework.security.web.context
        .NullSecurityContextRepository;

import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

import java.util.Collections;
import java.util.List;

@Configuration(proxyBeanMethods = false)
@Profile("local-dev")
class InstitutionSetupSecurityConfiguration {

    private static final String BASE_PATH =
            "/api/core/institution-setup";

    // =====================================================
    // 1. CADENA DE SEGURIDAD INSTITUCIONAL
    // =====================================================

    @Bean
    @Order(Ordered.HIGHEST_PRECEDENCE)
    SecurityFilterChain institutionSetupFilterChain(
            HttpSecurity http,
            InstitutionSetupAuthorization authorization)
            throws Exception {

        http

            .securityMatcher(
                BASE_PATH,
                BASE_PATH + "/**"
            )

            .csrf(csrf -> csrf.disable())

            .formLogin(form -> form.disable())

            .httpBasic(basic -> basic.disable())

            .logout(logout -> logout.disable())

            .requestCache(cache -> cache.disable())

            .sessionManagement(session ->
                session.sessionCreationPolicy(
                    SessionCreationPolicy.STATELESS
                )
            )

            .securityContext(context ->
                context.securityContextRepository(
                    new NullSecurityContextRepository()
                )
            )

            .exceptionHandling(errors -> errors

                .authenticationEntryPoint(
                    (request, response, exception) -> {

                        response.setHeader(
                            HttpHeaders.CACHE_CONTROL,
                            "no-store"
                        );

                        response.setStatus(
                            HttpServletResponse.SC_UNAUTHORIZED
                        );
                    }
                )

                .accessDeniedHandler(
                    (request, response, exception) -> {

                        response.setHeader(
                            HttpHeaders.CACHE_CONTROL,
                            "no-store"
                        );

                        response.setStatus(
                            HttpServletResponse.SC_FORBIDDEN
                        );
                    }
                )
            )

            .addFilterBefore(

                new InstitutionTokenFilter(
                    authorization
                ),

                AnonymousAuthenticationFilter.class
            )

            .authorizeHttpRequests(requests -> requests

                .requestMatchers(
                    HttpMethod.POST,
                    BASE_PATH + "/authorize"
                )

                .hasRole("INSTITUTION_SETUP")

                .anyRequest()

                .denyAll()
            );

        return http.build();
    }

    // =====================================================
    // 2. FILTRO DE AUTORIZACION TEMPORAL
    // =====================================================

    private static final class InstitutionTokenFilter
            extends OncePerRequestFilter {

        private final InstitutionSetupAuthorization
                authorization;

        private InstitutionTokenFilter(
                InstitutionSetupAuthorization authorization) {

            this.authorization = authorization;
        }

        @Override
        protected void doFilterInternal(

                HttpServletRequest request,

                HttpServletResponse response,

                FilterChain filterChain)

                throws ServletException, IOException {

            SecurityContextHolder.clearContext();

            try {

                var headers = Collections.list(
                    request.getHeaders(
                        HttpHeaders.AUTHORIZATION
                    )
                );

                if (headers.size() == 1

                        && authorization.isValidCredential(
                            headers.getFirst()
                        )) {

                    var authentication =
                        UsernamePasswordAuthenticationToken
                            .authenticated(

                                "institution-setup",

                                null,

                                List.of(
                                    new SimpleGrantedAuthority(
                                        "ROLE_INSTITUTION_SETUP"
                                    )
                                )
                            );

                    var context =
                        SecurityContextHolder
                            .createEmptyContext();

                    context.setAuthentication(
                        authentication
                    );

                    SecurityContextHolder.setContext(
                        context
                    );
                }

                filterChain.doFilter(
                    request,
                    response
                );

            } finally {

                SecurityContextHolder.clearContext();
            }
        }
    }
}
