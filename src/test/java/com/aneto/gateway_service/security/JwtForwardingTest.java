package com.aneto.gateway_service.security;

import com.aneto.gateway_service.service.JwtService;
import io.jsonwebtoken.Claims;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class JwtForwardingTest {
    @ParameterizedTest
    @CsvSource({
            "/api/v1/training/workout-session/fixture, true",
            "/api/v1/planos/fixture/reativar, true",
            "/api/planos/fixture, true",
            "/api/admin/exercises/1, true",
            "/api/registros-treino/todos, true",
            "/api/planosPagamento/socio/5, true",
            "/api/precos-pt/5, true",
            "/api/registos/perfil, true",
            "/api/registos/all, true",
            "/api/auditoria/registo/fixture, true",
            "/api/v1/orcamento/2026-01, true",
            "/api/admin/expenses/fixture, true",
            "/api/v1/admin/monitoring/email/logs, true",
            "/api/email/send, true",
            "/api/auth/logout/fixture, true",
            "/api/auth/mfa-setup, true",
            "/api/v1/concertos, false"
    })
    void forwardsVerifiedBearerOnlyToProtectedTrainingRoutes(String path, boolean forward) {
        var service = mock(JwtService.class);
        var claims = mock(Claims.class);
        String account = "12345678-1111-2222-3333-012345678901";
        when(service.isValid("fixture")).thenReturn(true);
        when(service.extractAllClaims("fixture")).thenReturn(claims);
        when(claims.getSubject()).thenReturn("fixture");
        when(claims.get("userPublicId", String.class)).thenReturn(account);
        when(claims.get("roles", List.class)).thenReturn(List.of("USER"));
        var request = MockServerHttpRequest.get(path)
                .header("Authorization", "Bearer fixture")
                .header("X-User-Id", "spoofed")
                .header("X-User-Name", "spoofed")
                .header("X-User-Roles", "ROLE_ADMIN").build();
        var filter = new JwtAuthFilter(service);
        var config = new JwtAuthFilter.Config();
        config.setForwardBearer(path.startsWith("/api/auth/"));
        filter.apply(config).filter(MockServerWebExchange.from(request), exchange -> {
            var headers = exchange.getRequest().getHeaders();
            assertEquals(forward ? "Bearer fixture" : null, headers.getFirst("Authorization"));
            assertEquals(List.of(account), headers.get("X-User-Id"));
            assertEquals(List.of("fixture"), headers.get("X-User-Name"));
            assertEquals(List.of("ROLE_USER"), headers.get("X-User-Roles"));
            return Mono.empty();
        }).block();
    }
}
