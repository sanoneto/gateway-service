package com.aneto.gateway_service.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.reactive.EnableWebFluxSecurity;
import org.springframework.security.config.web.server.ServerHttpSecurity;
import org.springframework.security.web.server.SecurityWebFilterChain;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.reactive.CorsConfigurationSource;
import org.springframework.web.cors.reactive.UrlBasedCorsConfigurationSource;

import org.springframework.security.web.server.util.matcher.ServerWebExchangeMatcher.MatchResult;
import java.util.Arrays;
import java.util.List;

@Configuration
@EnableWebFluxSecurity
public class SecurityConfig {

    @Value("${app.security.cors.allowed-origins:http://localhost:5173,http://localhost:4173}")
    private String allowedOriginsRaw;

    @Value("${app.security.cors.allowed-methods:GET,POST,PUT,DELETE,OPTIONS,PATCH}")
    private String allowedMethodsRaw;

    @Value("${app.security.cors.allowed-headers:*}")
    private String allowedHeadersRaw;

    @Bean
    public SecurityWebFilterChain springSecurityFilterChain(ServerHttpSecurity http) {
        return http
                // 1. Desativa CSRF
                .csrf(ServerHttpSecurity.CsrfSpec::disable)

                // 2. Associa o CorsConfigurationSource
                .cors(cors -> cors.configurationSource(corsConfigurationSource()))

                // 3. Regras de Autorização
                .authorizeExchange(exchanges -> exchanges
                        // PERMISSÃO CRÍTICA: Permite SEMPRE requisições HTTP OPTIONS (Preflight)
                        .matchers(exchange -> {
                            var request = exchange.getRequest();
                            var params = request.getQueryParams();
                            return HttpMethod.GET.equals(request.getMethod())
                                    && "/socket.io/".equals(request.getURI().getRawPath())
                                    && "websocket".equalsIgnoreCase(request.getHeaders().getUpgrade())
                                    && "4".equals(params.getFirst("EIO"))
                                    && "websocket".equals(params.getFirst("transport"))
                                    && !params.containsKey("token")
                                    ? MatchResult.match() : MatchResult.notMatch();
                        }).permitAll()
                        .pathMatchers(HttpMethod.OPTIONS, "/**").permitAll()

                        // Rotas Públicas
                        .pathMatchers("/actuator/health", "/actuator/health/**").permitAll()
                        .pathMatchers("/api/auth/**").permitAll()
                        .pathMatchers("/api/**").permitAll()

                        .anyExchange().authenticated()
                )
                .build();
    }

    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration configuration = new CorsConfiguration();

        // Faz parse das origens do application.yml
        List<String> origins = Arrays.stream(allowedOriginsRaw.split(","))
                .map(String::trim)
                .toList();

        List<String> methods = Arrays.stream(allowedMethodsRaw.split(","))
                .map(String::trim)
                .toList();

        List<String> headers = allowedHeadersRaw.equals("*")
                ? List.of("*")
                : Arrays.stream(allowedHeadersRaw.split(",")).map(String::trim).toList();

        configuration.setAllowedOrigins(origins.stream()
                .filter(s -> s.startsWith("https://") || s.startsWith("http://localhost:") || s.startsWith("http://127.0.0.1:"))
                .filter(s -> !s.contains("*")).toList());
        configuration.setAllowedMethods(methods);
        var browserHeaders = new java.util.ArrayList<>(headers);
        browserHeaders.add("X-ProAct-Web");
        configuration.setAllowedHeaders(browserHeaders);
        configuration.setAllowCredentials(true);
        configuration.setMaxAge(3600L);

        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/**", configuration);
        return source;
    }
}