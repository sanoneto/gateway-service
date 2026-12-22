package com.aneto.gateway_service.security;

import com.aneto.gateway_service.service.JwtService;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpCookie;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class BrowserSessionTest {
    private final JwtService jwt = mock(JwtService.class);
    private final BrowserSessionFilter filter = new BrowserSessionFilter("https://app.example.org", "http://localhost", jwt);
    private void denied(String origin, String marker, int expected) {
        var request = MockServerHttpRequest.post("/api/v1/vault")
                .header("Origin", origin).header("Authorization", "Bearer " + marker)
                .cookie(new HttpCookie("__Host-proact", "head.claims.signature")).build();
        var exchange = MockServerWebExchange.from(request);
        filter.filter(exchange, ignored -> {throw new AssertionError("Unexpected downstream call");}).block();
        assertEquals(expected, exchange.getResponse().getStatusCode().value());
        verifyNoInteractions(jwt);
    }
    @Test void rejectsCrossSite() { denied("https://other.example.org", "web.claims.session", 403); }
    @Test void rejectsMismatchedReference() { denied("https://app.example.org", "web.other.session", 401); }
    @Test void rejectsMissingOriginForWrite() { denied("null", "web.claims.session", 403); }
}
