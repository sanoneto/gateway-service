package com.aneto.gateway_service.security;

import org.junit.jupiter.api.*;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import reactor.netty.http.server.HttpServer;
import java.net.URI;
import java.net.http.*;
import java.util.concurrent.*;
import static org.junit.jupiter.api.Assertions.*;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
    properties={"server.address=127.0.0.1","management.server.port=0","management.server.address=127.0.0.1"})
class SocketRoutingTest {
    static final reactor.netty.DisposableServer endpoint = HttpServer.create().host("127.0.0.1").port(0)
            .route(r -> r.ws("/socket.io/", (in,out) -> out.sendString(in.receive().asString())))
            .bindNow();
    @DynamicPropertySource static void configure(DynamicPropertyRegistry props) {
        props.add("URI_AUTH_SOCKET", () -> "ws://127.0.0.1:" + endpoint.port());
    }
    @AfterAll static void close() { endpoint.disposeNow(); }
    @Test void upgradeOnly(@LocalServerPort int port) throws Exception {
        var client = HttpClient.newHttpClient();
        var target = "://127.0.0.1:" + port + "/socket.io/?EIO=4&transport=websocket";
        var echoed = new CompletableFuture<String>();
        var ws = client.newWebSocketBuilder().header("Origin", "http://localhost:5173")
                .buildAsync(URI.create("ws"+target), new WebSocket.Listener() {
                    public CompletionStage<?> onText(WebSocket s, CharSequence text, boolean last) {
                        echoed.complete(text.toString());
                        return null;
                    }
                }).get(6,TimeUnit.SECONDS);
        ws.sendText("handshake",true).join();
        assertEquals("handshake",echoed.get(5,TimeUnit.SECONDS));
        ws.abort();
        assertEquals(401,client.send(HttpRequest.newBuilder(URI.create("http"+target)).build(),
                HttpResponse.BodyHandlers.discarding()).statusCode());
    }
}
