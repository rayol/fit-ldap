package br.edu.ufam.fitldap;

import com.sun.net.httpserver.HttpServer;
import com.unboundid.util.json.JSONObject;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.function.Supplier;

/** Read-only HTTP endpoint used by health checks and by the console. */
public final class StatusServer {

    private StatusServer() {
    }

    public static HttpServer start(int port, Supplier<JSONObject> status) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress(port), 16);
        server.createContext("/status", exchange -> {
            try (exchange) {
                byte[] body = status.get().toString().getBytes(StandardCharsets.UTF_8);
                exchange.getResponseHeaders().set("Content-Type", "application/json");
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        server.start();
        return server;
    }
}
