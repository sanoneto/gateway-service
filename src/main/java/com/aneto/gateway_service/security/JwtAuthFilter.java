package com.aneto.gateway_service.security;

import com.aneto.gateway_service.service.JwtService;
import io.jsonwebtoken.Claims;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;
import java.util.UUID;
import java.util.stream.Collectors;

@Component
public class JwtAuthFilter extends AbstractGatewayFilterFactory<JwtAuthFilter.Config> {

    private static final Logger LOGGER = LoggerFactory.getLogger(JwtAuthFilter.class);
    private static final String BEARER_PREFIX = "Bearer ";

    private final JwtService jwtService;

    public JwtAuthFilter(JwtService jwtService) {
        super(Config.class);
        this.jwtService = jwtService;
        LOGGER.info("JwtAuthFilter inicializado com JwtService injetado.");
    }

    public static class Config {
        private boolean forwardBearer;

        public boolean isForwardBearer() {
            return forwardBearer;
        }

        public void setForwardBearer(boolean forwardBearer) {
            this.forwardBearer = forwardBearer;
        }
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            ServerHttpRequest request = exchange.getRequest();

            if (!request.getHeaders().containsKey(HttpHeaders.AUTHORIZATION)) {
                return this.onError(exchange, "Header de Autorização não encontrado.", HttpStatus.UNAUTHORIZED);
            }

            String authHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
            String token = null;

            if (authHeader != null && authHeader.startsWith(BEARER_PREFIX)) {
                token = authHeader.substring(BEARER_PREFIX.length());
            }

            if (token == null || !jwtService.isValid(token)) {
                return this.onError(exchange, "Token JWT inválido ou expirado.", HttpStatus.UNAUTHORIZED);
            }

            Claims claims = jwtService.extractAllClaims(token);
            ServerWebExchange mutatedExchange = addClaimsToHeaders(exchange, claims, config.isForwardBearer());

            return chain.filter(mutatedExchange);
        };
    }

    private Mono<Void> onError(ServerWebExchange exchange, String reason, HttpStatus httpStatus) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(httpStatus);
        response.getHeaders().add("X-Auth-Error", reason);
        return response.setComplete();
    }

    private ServerWebExchange addClaimsToHeaders(ServerWebExchange exchange, Claims claims, boolean forwardBearer) {
        String subject = claims.getSubject();
        String userPublicId = resolveUserPublicId(claims, subject);
        String username = firstNonBlank(claims.get("username", String.class), subject);

        @SuppressWarnings("unchecked")
        List<String> rolesList = claims.get("roles", List.class);

        List<String> prefixedRoles = (rolesList != null)
                ? rolesList.stream()
                .map(role -> {
                    String upper = role.toUpperCase();
                    return upper.startsWith("ROLE_") ? upper : "ROLE_" + upper;
                })
                .collect(Collectors.toList())
                : List.of("ROLE_ESTAGIÁRIO");

        String rolesHeader = String.join(",", prefixedRoles);

        String path = exchange.getRequest().getPath().pathWithinApplication().value();
        ServerHttpRequest.Builder requestBuilder = exchange.getRequest().mutate().headers(headers -> {
            headers.remove("X-User-Id");
            headers.remove("X-User-Public-Id");
            headers.remove("X-User-Role");
            headers.remove("X-Internal-Key");
            headers.remove("X-User-Name");
            headers.remove("X-User-Roles");
            headers.set("X-User-Roles", rolesHeader);
            if (userPublicId != null) headers.set("X-User-Id", userPublicId);
            if (username != null) headers.set("X-User-Name", username);
            if (!forwardBearer && !requiresVerifiedIdentityDownstream(path)) headers.remove(HttpHeaders.AUTHORIZATION);
        });

        ServerHttpRequest mutatedRequest = requestBuilder.build();
        return exchange.mutate().request(mutatedRequest).build();
    }

    private boolean requiresVerifiedIdentityDownstream(String path) {
        return isUnder(path, "/api/v1/eventos") || isUnder(path, "/api/v1/empresas") || isUnder(path, "/api/registos") || isUnder(path, "/api/auditoria")
                || isUnder(path, "/api/email") || isUnder(path, "/api/v1/admin/monitoring")
                || isUnder(path, "/api/admin/expenses") || isUnder(path, "/api/v1/orcamento") || isUnder(path, "/api/v1/training") || isUnder(path, "/api/v1/planos")
                || isUnder(path, "/api/planos") || isUnder(path, "/api/admin/exercises")
                || isUnder(path, "/api/registros-treino") || isUnder(path, "/api/planosPagamento")
                || isUnder(path, "/api/precos-pt");
    }

    private boolean isUnder(String path, String prefix) {
        return path.equals(prefix) || path.startsWith(prefix + "/");
    }

    private String resolveUserPublicId(Claims claims, String subject) {
        String claimPublicId = claims.get("userPublicId", String.class);
        if (claimPublicId != null && !claimPublicId.isBlank()) {
            return claimPublicId.trim();
        }

        // Fallback apenas caso o subject já seja um UUID válido
        if (subject != null && !subject.isBlank()) {
            try {
                return UUID.fromString(subject.trim()).toString();
            } catch (IllegalArgumentException ignored) {
            }
        }

        return subject;
    }

    private String firstNonBlank(String... values) {
        if (values == null) return null;
        for (String v : values) {
            if (v != null && !v.isBlank()) {
                return v.trim();
            }
        }
        return null;
    }
}
