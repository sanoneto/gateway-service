package com.aneto.gateway_service.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.annotation.Order;
import org.springframework.http.*;
import org.springframework.stereotype.Component;
import org.springframework.web.server.*;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.*;
import java.util.stream.Collectors;

/** Require both the host-only cookie and the session-specific request reference. */
@Component
@Order(-50)
public class BrowserSessionFilter implements WebFilter {
    private static final String COOKIE = "__Host-proact";
    private static final String WEB = "X-ProAct-Web";
    private static final String SOCKET = "X-ProAct-Socket-Session";
    private final Set<String> origins;
    private final WebClient auth;
    private final com.aneto.gateway_service.service.JwtService jwtService;

    public BrowserSessionFilter(@Value("${app.security.cors.allowed-origins:http://localhost:5173,http://localhost:4173}") String allowed,
                                @Value("${URI_AUTH_SERVICE:http://localhost:8081}") String authUrl, com.aneto.gateway_service.service.JwtService jwtService) {
        this.jwtService = jwtService;
        this.origins = Arrays.stream(allowed.split(",")).map(String::trim)
                .filter(s -> s.startsWith("https://") || s.startsWith("http://127.0.0.1:") || s.startsWith("http://localhost:"))
                .collect(Collectors.toUnmodifiableSet());
        this.auth = WebClient.builder().baseUrl(authUrl).build();
    }

    private Mono<Void> reject(ServerWebExchange exchange, HttpStatus code) {
        exchange.getResponse().setStatusCode(code);
        exchange.getResponse().getHeaders().setCacheControl("no-store");
        return exchange.getResponse().setComplete();
    }

    @Override public Mono<Void> filter(ServerWebExchange exchange, WebFilterChain chain) {
        var request = exchange.getRequest();
        var headers = request.getHeaders();
        String path = request.getURI().getRawPath();
        if (request.getMethod() == HttpMethod.OPTIONS) return chain.filter(exchange);
        String origin = headers.getOrigin();
        String authorization = headers.getFirst(HttpHeaders.AUTHORIZATION);
        boolean reference = authorization != null && authorization.startsWith("Bearer web.");
        boolean socket = path.equals("/socket.io/") && "websocket".equalsIgnoreCase(headers.getUpgrade());
        var cookies = request.getCookies().getOrDefault(COOKIE, List.of());
        boolean login = Set.of("/api/auth/login", "/api/auth/google", "/api/auth/facebook", "/api/auth/verify", "/api/auth/verify-mfa", "/api/auth/register").contains(path) && request.getMethod() == HttpMethod.POST
                && (origin != null || headers.containsKey(WEB));
        boolean web = reference || login || (socket && !cookies.isEmpty());
        if (web && (origin == null ? request.getMethod() != HttpMethod.GET || socket : !origins.contains(origin))) {
            return reject(exchange, HttpStatus.FORBIDDEN);
        }
        if (login && !reference && !"1".equals(headers.getFirst(WEB))) return reject(exchange, HttpStatus.FORBIDDEN);
        if (web && cookies.size() > 1) return reject(exchange, HttpStatus.UNAUTHORIZED);
        String jwt = cookies.isEmpty() ? "" : cookies.get(0).getValue();
        if (reference) {
            String[] parts = jwt.split("\\.");
            if (!path.startsWith("/api/") || parts.length != 3 || headers.get(HttpHeaders.AUTHORIZATION).size() != 1
                    || !authorization.equals("Bearer web." + parts[1] + ".session")) {
                return reject(exchange, HttpStatus.UNAUTHORIZED);
            }
        }
        var forwarded = request.mutate().headers(h -> {
            h.remove(WEB);
            h.remove(SOCKET);
            if (web) h.set(WEB, "1");
            if (reference) h.setBearerAuth(jwt);
            if (socket && !jwt.isEmpty()) h.set(SOCKET, jwt);
        }).build();
        var next = exchange.mutate().request(forwarded).build();
        String bearer = forwarded.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
        if (!path.startsWith("/api/") || bearer == null || !bearer.startsWith("Bearer ")) return chain.filter(next);
        if (!jwtService.isValid(bearer.substring(7))) return reject(exchange, HttpStatus.UNAUTHORIZED);
        // Verify revocation for every downstream service, including routes that only receive identity headers.
        return auth.get().uri("/internal/session/identity").header(HttpHeaders.AUTHORIZATION, bearer)
                .exchangeToMono(r -> Mono.just(r.statusCode().value()))
                .timeout(Duration.ofSeconds(4)).onErrorReturn(503)
                .flatMap(status -> status == 204 ? chain.filter(next) :
                        reject(exchange, status == 401 || status == 403 ? HttpStatus.UNAUTHORIZED : HttpStatus.SERVICE_UNAVAILABLE));
    }
}
