package com.aneto.gateway_service.security;

import com.sun.net.httpserver.HttpServer;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class TrainingPlanRoutingTest {
    private static final String SIGNING_KEY = UUID.randomUUID().toString();
    private static final String ACCOUNT = UUID.randomUUID().toString();
    private static final String PLAN = UUID.randomUUID().toString();
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(5);
    private static final ConcurrentHashMap<String, AtomicInteger> DOWNSTREAM_REQUESTS = new ConcurrentHashMap<>();
    private static final HttpServer DOWNSTREAM = startDownstream();

    @LocalServerPort
    private int port;

    private final HttpClient client = HttpClient.newBuilder().connectTimeout(HTTP_TIMEOUT).build();

    @DynamicPropertySource
    static void configure(DynamicPropertyRegistry registry) {
        registry.add("jwt.secret", () -> SIGNING_KEY);
        registry.add("management.server.port", () -> 0);
        registry.add("server.address", () -> "127.0.0.1");
        registry.add("management.server.address", () -> "127.0.0.1");
        registry.add("URI_AUTH_SERVICE", () -> "http://127.0.0.1:" + DOWNSTREAM.getAddress().getPort());
        registry.add("URI_REGISTO_HORAS",
                () -> "http://127.0.0.1:" + DOWNSTREAM.getAddress().getPort());
    }

    @AfterAll
    static void stopDownstream() {
        DOWNSTREAM.stop(0);
    }

    @Test
    void allowsThePurchaseIdempotencyHeaderInCorsPreflight() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/api/registros-treino/save-complex"))
                .timeout(HTTP_TIMEOUT)
                .header("Origin", "http://localhost:5173")
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "Authorization,Content-Type,Idempotency-Key")
                .method("OPTIONS", HttpRequest.BodyPublishers.noBody()).build();
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode());
        assertTrue(response.headers().firstValue("Access-Control-Allow-Headers").orElse("")
                .toLowerCase(java.util.Locale.ROOT).contains("idempotency-key"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/planos", "/api/v1/planos"})
    void forwardsConsultationAndEditionWithTheVerifiedIdentity(String prefix) throws Exception {
        String bearer = signedToken(SIGNING_KEY, Instant.now().plusSeconds(120));
        assertForwarded("GET", prefix + "?page=0&size=10", "", bearer);
        assertForwarded("GET", prefix + "/" + PLAN, "", bearer);
        assertForwarded("PUT", prefix + "/" + PLAN, "{}", bearer);
        assertForwarded("PATCH", prefix + "/" + PLAN + "/atualizar-status", "{}", bearer);
        assertForwarded("GET", prefix + "/exercicios/alternativas", "", bearer);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/planos", "/api/v1/planos"})
    void rejectsUnauthenticatedInvalidAndExpiredRequests(String prefix) throws Exception {
        String invalid = signedToken(UUID.randomUUID().toString(), Instant.now().plusSeconds(120));
        String expired = signedToken(SIGNING_KEY, Instant.now().minusSeconds(120));
        for (String token : List.of("", invalid, expired)) {
            assertRejectedBeforeDownstream("GET", prefix, "", token);
            assertRejectedBeforeDownstream("PUT", prefix + "/" + PLAN, "{}", token);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/planos", "/api/v1/planos"})
    void preservesDownstreamErrorStatuses(String prefix) throws Exception {
        String bearer = signedToken(SIGNING_KEY, Instant.now().plusSeconds(120));
        for (int status : List.of(403, 404, 500)) {
            var response = send("GET", prefix + "/fixture-response/" + status, "", bearer);
            assertEquals(status, response.statusCode());
            assertEquals("downstream-" + status, response.body());
        }
    }

    private void assertRejectedBeforeDownstream(String method, String path, String body, String token) throws Exception {
        String requestId = UUID.randomUUID().toString();
        assertEquals(401, send(method, path, body, token, requestId).statusCode());
        assertEquals(0, DOWNSTREAM_REQUESTS.getOrDefault(requestId, new AtomicInteger()).get());
    }

    private void assertForwarded(String method, String path, String body, String bearer) throws Exception {
        var response = send(method, path, body, bearer);
        assertEquals(200, response.statusCode());
        assertEquals(List.of(method, path, "Bearer " + bearer, ACCOUNT, "fixture", "ROLE_ESPECIALISTA", body),
                List.of(response.body().split("\\n", -1)));
    }

    private HttpResponse<String> send(String method, String path, String body, String token) throws Exception {
        return send(method, path, body, token, UUID.randomUUID().toString());
    }

    private HttpResponse<String> send(String method, String path, String body, String token, String requestId)
            throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + path))
                .timeout(HTTP_TIMEOUT)
                .header("X-Test-Request-Id", requestId)
                .header("X-User-Id", "untrusted-id")
                .header("X-User-Name", "untrusted-name")
                .header("X-User-Roles", "ROLE_ADMIN")
                .header("Content-Type", "application/json")
                .method(method, body.isEmpty() ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body));
        if (!token.isEmpty()) {
            request.header("Authorization", "Bearer " + token);
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String signedToken(String key, Instant expiry) {
        return Jwts.builder().setSubject("fixture").claim("userPublicId", ACCOUNT)
                .claim("roles", List.of("ESPECIALISTA")).setExpiration(Date.from(expiry))
                .signWith(Keys.hmacShaKeyFor(key.getBytes(StandardCharsets.UTF_8))).compact();
    }

    private static HttpServer startDownstream() {
        try {
            var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/internal/session/identity", exchange -> {
                exchange.sendResponseHeaders(204, -1);
                exchange.close();
            });
            server.createContext("/", exchange -> {
                try (exchange) {
                    var headers = exchange.getRequestHeaders();
                    String requestId = headers.getFirst("X-Test-Request-Id");
                    if (requestId != null) {
                        DOWNSTREAM_REQUESTS.computeIfAbsent(requestId, key -> new AtomicInteger()).incrementAndGet();
                    }
                    String path = exchange.getRequestURI().getPath();
                    if (path.matches(".*/fixture-response/(403|404|500)")) {
                        int status = Integer.parseInt(path.substring(path.lastIndexOf('/') + 1));
                        byte[] error = ("downstream-" + status).getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(status, error.length);
                        exchange.getResponseBody().write(error);
                        return;
                    }
                    String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
                    byte[] response = String.join("\n", exchange.getRequestMethod(),
                            exchange.getRequestURI().toString(), headers.getFirst("Authorization"),
                            headers.getFirst("X-User-Id"), headers.getFirst("X-User-Name"),
                            headers.getFirst("X-User-Roles"), body).getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, response.length);
                    exchange.getResponseBody().write(response);
                }
            });
            server.start();
            return server;
        } catch (IOException exception) {
            throw new IllegalStateException("Could not start the isolated downstream HTTP server", exception);
        }
    }
    @Test
    void fiscalRoutes() throws Exception {
        assertRejectedBeforeDownstream("GET", "/api/v1/empresas", "", "");
        assertRejectedBeforeDownstream("GET", "/api/v1/eventos", "", "");
        assertForwarded("GET", "/api/v1/empresas", "", signedToken(SIGNING_KEY, Instant.now().plusSeconds(120)));
        assertForwarded("GET", "/api/v1/eventos", "", signedToken(SIGNING_KEY, Instant.now().plusSeconds(120)));
    }
}
