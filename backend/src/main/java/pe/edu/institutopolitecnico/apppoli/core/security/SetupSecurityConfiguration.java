package pe.edu.institutopolitecnico.apppoli.core.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

import org.springframework.http.HttpMethod;

import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.DefaultOAuth2AuthenticatedPrincipal;
import org.springframework.security.oauth2.server.resource.introspection.BadOpaqueTokenException;
import org.springframework.security.oauth2.server.resource.introspection.OpaqueTokenIntrospector;
import org.springframework.security.web.SecurityFilterChain;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

@Configuration(proxyBeanMethods = false)
public class SetupSecurityConfiguration {

    @Bean
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            OpaqueTokenIntrospector introspector)
            throws Exception {

        http
            .csrf(AbstractHttpConfigurer::disable)

            .httpBasic(AbstractHttpConfigurer::disable)

            .formLogin(AbstractHttpConfigurer::disable)

            .logout(AbstractHttpConfigurer::disable)

            .requestCache(AbstractHttpConfigurer::disable)

            .sessionManagement(session -> session
                    .sessionCreationPolicy(
                            SessionCreationPolicy.STATELESS
                    )
            )

            .authorizeHttpRequests(auth -> auth

                    .requestMatchers(
                            HttpMethod.GET,
                            "/api/core/status",
                            "/api/core/installation/status",
                            "/api/core/installation/state"
                    ).permitAll()

                    .requestMatchers(
                            HttpMethod.POST,
                            "/api/core/installation/test-connection",
                            "/api/core/installation/initialize"
                    ).hasRole("SETUP")

                    .anyRequest().denyAll()
            )

            .oauth2ResourceServer(oauth -> oauth

                    .opaqueToken(opaque ->
                            opaque.introspector(introspector)
                    )
            );

        return http.build();
    }

    @Bean
    public OpaqueTokenIntrospector setupTokenIntrospector(

            @Value("${app-poli.setup.enabled:false}")
            boolean enabled,

            @Value("${app-poli.setup.token-sha256:}")
            String tokenHash,

            @Value("${app-poli.setup.token-expires-at:}")
            String expiresAt) {

        if (!enabled) {

            return token -> {
                throw invalidToken();
            };
        }

        if (!tokenHash.matches("[0-9a-fA-F]{64}")) {

            throw new IllegalStateException(
                    "Huella de instalacion invalida"
            );
        }

        Instant expiration;

        try {

            expiration = Instant.parse(expiresAt);

        } catch (DateTimeParseException e) {

            throw new IllegalStateException(
                    "Vencimiento de instalacion invalido"
            );
        }

        byte[] expectedHash =
                HexFormat.of().parseHex(tokenHash);

        return token -> {

            if (token == null
                    || !token.matches("[0-9a-f]{64}")
                    || !Instant.now().isBefore(expiration)
                    || !MessageDigest.isEqual(
                            expectedHash,
                            sha256(token))) {

                throw invalidToken();
            }

            return new DefaultOAuth2AuthenticatedPrincipal(
                    "setup",
                    Map.of("sub", "setup"),
                    List.of(
                            new SimpleGrantedAuthority(
                                    "ROLE_SETUP"
                            )
                    )
            );
        };
    }

    private static byte[] sha256(String value) {

        try {

            return MessageDigest.getInstance("SHA-256")
                    .digest(
                            value.getBytes(
                                    StandardCharsets.US_ASCII
                            )
                    );

        } catch (NoSuchAlgorithmException e) {

            throw new IllegalStateException(
                    "SHA-256 no disponible"
            );
        }
    }

    private static BadOpaqueTokenException invalidToken() {

        return new BadOpaqueTokenException(
                "Token de instalacion invalido"
        );
    }
}