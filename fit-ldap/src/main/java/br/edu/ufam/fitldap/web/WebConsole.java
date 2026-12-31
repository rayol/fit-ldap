package br.edu.ufam.fitldap.web;

import br.edu.ufam.fitldap.Config;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.unboundid.ldap.sdk.*;
import com.unboundid.ldap.sdk.extensions.PasswordModifyExtendedRequest;
import com.unboundid.ldap.sdk.extensions.PasswordModifyExtendedResult;
import com.unboundid.util.ssl.PEMFileTrustManager;
import com.unboundid.util.ssl.SSLUtil;
import com.unboundid.util.json.JSONArray;
import com.unboundid.util.json.JSONBoolean;
import com.unboundid.util.json.JSONException;
import com.unboundid.util.json.JSONNumber;
import com.unboundid.util.json.JSONObject;
import com.unboundid.util.json.JSONString;
import com.unboundid.util.json.JSONValue;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;

/**
 * Administration console. It is an ordinary LDAP client: it knows nothing about replication, only the
 * addresses of the gateways, and switches to the next gateway when one stops answering.
 */
public final class WebConsole {

    private static final Logger LOG = LoggerFactory.getLogger(WebConsole.class);
    private static final Duration SESSION_LIFETIME = Duration.ofMinutes(30);
    private static final int MAX_BODY = 1 << 20;
    private static final int PAGE_LIMIT = 500;
    private static final String COOKIE = "fitldap";

    private final String base;
    private final ServerSet gateways;
    private final List<URI> nodes;
    private final byte[] page;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();
    private final Map<String, Login> logins = new ConcurrentHashMap<>();
    private final SecureRandom random = new SecureRandom();

    private record Login(String dn, String password, long expires) {
    }

    private static final class HttpError extends Exception {
        final int status;

        HttpError(int status, String message) {
            super(message);
            this.status = status;
        }
    }

    private interface Action {
        JSONObject run(LDAPConnection connection, Login login, JSONObject body) throws LDAPException, HttpError;
    }

    private WebConsole(Config config) throws Exception {
        base = config.require("BASE_DN");
        List<String> addresses = config.list("GATEWAYS", "gateway1:636,gateway2:636");
        LDAPConnectionOptions options = new LDAPConnectionOptions();
        options.setConnectTimeoutMillis(3_000);
        options.setResponseTimeoutMillis(45_000);
        SSLUtil tls = new SSLUtil(new PEMFileTrustManager(new File(config.require("CA_FILE"))));
        options.setSSLSocketVerifier(new com.unboundid.util.ssl.HostNameSSLSocketVerifier(false));
        FailoverServerSet failover = new FailoverServerSet(
                addresses.stream().map(a -> a.split(":")[0]).toArray(String[]::new),
                addresses.stream().mapToInt(a -> Integer.parseInt(a.split(":")[1])).toArray(),
                tls.createSSLSocketFactory(), options);
        gateways = failover;
        nodes = config.list("STATUS_NODES", "").stream().map(n -> URI.create("http://" + n + "/status")).toList();
        try (InputStream in = WebConsole.class.getResourceAsStream("/web/index.html")) {
            page = in.readAllBytes();
        }
    }

    public static void start(Config config) throws Exception {
        WebConsole console = new WebConsole(config);
        HttpServer server = HttpServer.create(new InetSocketAddress(config.integer("HTTP_PORT", 8080)), 64);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.createContext("/", console::servePage);
        server.createContext("/api/login", exchange -> console.handle(exchange, console::login));
        server.createContext("/api/logout", exchange -> console.handle(exchange, console::logout));
        console.route(server, "/api/me", console::me);
        console.route(server, "/api/search", console::search);
        console.route(server, "/api/add", console::add);
        console.route(server, "/api/modify", console::modify);
        console.route(server, "/api/delete", console::delete);
        console.route(server, "/api/password", console::password);
        console.route(server, "/api/status", console::status);
        server.start();
        LOG.info("Console is up");
    }

    // ---------------------------------------------------------------- HTTP

    private interface Handler {
        JSONObject run(HttpExchange exchange, JSONObject body) throws LDAPException, HttpError;
    }

    private void route(HttpServer server, String path, Action action) {
        server.createContext(path, exchange -> handle(exchange, (e, body) -> {
            Login login = currentLogin(e);
            try (LDAPConnection connection = connect(login.dn(), login.password())) {
                return action.run(connection, login, body);
            }
        }));
    }

    private void servePage(HttpExchange exchange) throws IOException {
        try (exchange) {
            boolean found = exchange.getRequestURI().getPath().equals("/");
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.getResponseHeaders().set("Content-Security-Policy",
                    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
                            + "frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            exchange.sendResponseHeaders(found ? 200 : 404, found ? page.length : -1);
            if (found) {
                exchange.getResponseBody().write(page);
            }
        }
    }

    private void handle(HttpExchange exchange, Handler handler) throws IOException {
        try (exchange) {
            int status = 200;
            JSONObject reply;
            try {
                // a cross-site form cannot send this content type, which together with SameSite stops CSRF
                String type = exchange.getRequestHeaders().getFirst("Content-Type");
                if (!exchange.getRequestMethod().equals("POST") || type == null || !type.startsWith("application/json")) {
                    throw new HttpError(400, "invalid request");
                }
                byte[] body = exchange.getRequestBody().readNBytes(MAX_BODY);
                reply = handler.run(exchange, new JSONObject(new String(body, StandardCharsets.UTF_8)));
            } catch (HttpError e) {
                status = e.status;
                reply = error(e.getMessage());
            } catch (LDAPException e) {
                status = e.getResultCode().equals(ResultCode.INVALID_CREDENTIALS) ? 401 : 422;
                reply = error(describe(e));
            } catch (JSONException e) {
                status = 400;
                reply = error("invalid JSON");
            } catch (RuntimeException e) {
                LOG.error("Failure in {}", exchange.getRequestURI(), e);
                status = 500;
                reply = error("internal error");
            }
            byte[] bytes = reply.toString().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.getResponseHeaders().set("Cache-Control", "no-store");
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }

    private static JSONObject error(String message) {
        return new JSONObject(Map.of("error", new JSONString(message)));
    }

    private static String describe(LDAPException e) {
        String reason = switch (e.getResultCode().intValue()) {
            case ResultCode.INVALID_CREDENTIALS_INT_VALUE -> "Incorrect username or password.";
            case ResultCode.INSUFFICIENT_ACCESS_RIGHTS_INT_VALUE -> "You do not have permission to do that.";
            case ResultCode.ENTRY_ALREADY_EXISTS_INT_VALUE -> "An entry with that name already exists.";
            case ResultCode.NO_SUCH_OBJECT_INT_VALUE -> "Entry not found.";
            case ResultCode.NOT_ALLOWED_ON_NONLEAF_INT_VALUE -> "Remove the entries below this one first.";
            case ResultCode.OBJECT_CLASS_VIOLATION_INT_VALUE -> "Invalid data";
            case ResultCode.BUSY_INT_VALUE -> "Too many attempts. Wait a minute.";
            case ResultCode.UNAVAILABLE_INT_VALUE -> "No quorum: fewer than 2f+1 replicas agreed.";
            case ResultCode.CONNECT_ERROR_INT_VALUE, ResultCode.SERVER_DOWN_INT_VALUE ->
                    "No gateway responded.";
            default -> "Operation refused (" + e.getResultCode().getName() + ")";
        };
        String detail = e.getDiagnosticMessage();
        return reason.endsWith(".") || detail == null ? reason : reason + ": " + detail;
    }

    // ---------------------------------------------------------------- sessions

    private LDAPConnection connect(String dn, String password) throws LDAPException {
        LDAPConnection connection = gateways.getConnection();
        try {
            connection.bind(dn, password);
            return connection;
        } catch (LDAPException e) {
            connection.close();
            throw e;
        }
    }

    private JSONObject login(HttpExchange exchange, JSONObject body) throws LDAPException, HttpError {
        String user = text(body, "user");
        String password = text(body, "password");
        if (password.isEmpty()) {
            throw new HttpError(401, "Enter the password.");
        }
        String dn = user.contains("=") ? user : new DN(new RDN("uid", user), new DN("ou=people," + base)).toString();
        connect(dn, password).close();
        long now = System.currentTimeMillis();
        logins.values().removeIf(login -> login.expires() < now);
        byte[] token = new byte[32];
        random.nextBytes(token);
        String id = Base64.getUrlEncoder().withoutPadding().encodeToString(token);
        logins.put(id, new Login(dn, password, now + SESSION_LIFETIME.toMillis()));
        exchange.getResponseHeaders().add("Set-Cookie",
                COOKIE + "=" + id + "; HttpOnly; SameSite=Strict; Path=/; Max-Age=" + SESSION_LIFETIME.toSeconds());
        return JSONObject.EMPTY_OBJECT;
    }

    private JSONObject logout(HttpExchange exchange, JSONObject body) {
        String id = cookie(exchange);
        if (id != null) {
            logins.remove(id);
        }
        return JSONObject.EMPTY_OBJECT;
    }

    private Login currentLogin(HttpExchange exchange) throws HttpError {
        String id = cookie(exchange);
        Login login = id == null ? null : logins.get(id);
        if (login == null || login.expires() < System.currentTimeMillis()) {
            throw new HttpError(401, "Session ended. Sign in again.");
        }
        return login;
    }

    private static String cookie(HttpExchange exchange) {
        String header = exchange.getRequestHeaders().getFirst("Cookie");
        if (header != null) {
            for (String part : header.split(";")) {
                if (part.strip().startsWith(COOKIE + "=")) {
                    return part.strip().substring(COOKIE.length() + 1);
                }
            }
        }
        return null;
    }

    // ---------------------------------------------------------------- directory

    private JSONObject me(LDAPConnection connection, Login login, JSONObject body) throws LDAPException {
        String dn = connection.processExtendedOperation("1.3.6.1.4.1.4203.1.11.3").getValue().stringValue()
                .replaceFirst("^dn:", "");
        boolean admin = connection.compare("cn=admins,ou=groups," + base, "member", dn).compareMatched();
        return new JSONObject(Map.of("dn", new JSONString(dn), "base", new JSONString(base),
                "admin", new JSONBoolean(admin)));
    }

    private JSONObject search(LDAPConnection connection, Login login, JSONObject body)
            throws LDAPException, HttpError {
        SearchScope scope = switch (text(body, "scope")) {
            case "base" -> SearchScope.BASE;
            case "one" -> SearchScope.ONE;
            default -> SearchScope.SUB;
        };
        Filter filter = Filter.create(text(body, "filter"));
        String term = body.getFieldAsString("term");
        if (term != null && !term.isBlank()) {
            List<Filter> any = new ArrayList<>();
            for (String name : List.of("uid", "cn", "mail", "ou")) {
                any.add(Filter.createSubstringFilter(name, null, new String[]{term.strip()}, null));
            }
            filter = Filter.createANDFilter(filter, Filter.createORFilter(any));
        }
        SearchRequest request = new SearchRequest(text(body, "base"), scope, filter);
        request.setSizeLimit(PAGE_LIMIT);
        SearchResult result;
        try {
            result = connection.search(request);
        } catch (LDAPSearchException e) {
            if (!e.getResultCode().equals(ResultCode.SIZE_LIMIT_EXCEEDED)) {
                throw e;
            }
            result = e.getSearchResult();
        }
        List<JSONValue> entries = new ArrayList<>();
        for (SearchResultEntry entry : result.getSearchEntries()) {
            Map<String, JSONValue> attributes = new LinkedHashMap<>();
            for (Attribute attribute : entry.getAttributes()) {
                attributes.put(attribute.getName(),
                        new JSONArray(Arrays.stream(attribute.getValues()).map(JSONString::new).toList()));
            }
            entries.add(new JSONObject(Map.of("dn", new JSONString(entry.getDN()),
                    "attributes", new JSONObject(attributes))));
        }
        return new JSONObject(Map.of("entries", new JSONArray(entries), "truncated",
                new JSONBoolean(result.getResultCode().equals(ResultCode.SIZE_LIMIT_EXCEEDED))));
    }

    private JSONObject add(LDAPConnection connection, Login login, JSONObject body) throws LDAPException, HttpError {
        // the console sends RDN and parent apart, so that the name can be escaped here
        String dn = new DN(new RDN(text(body, "rdnType"), text(body, "rdnValue")), new DN(text(body, "parent"))).toString();
        List<Attribute> attributes = new ArrayList<>();
        attributes(body).forEach((name, values) -> {
            if (!values.isEmpty()) {
                attributes.add(new Attribute(name, values));
            }
        });
        connection.add(dn, attributes);
        return new JSONObject(Map.of("dn", new JSONString(dn)));
    }

    private JSONObject modify(LDAPConnection connection, Login login, JSONObject body)
            throws LDAPException, HttpError {
        List<Modification> changes = new ArrayList<>();
        attributes(body).forEach((name, values) ->
                changes.add(new Modification(ModificationType.REPLACE, name, values.toArray(new String[0]))));
        connection.modify(text(body, "dn"), changes);
        return JSONObject.EMPTY_OBJECT;
    }

    private JSONObject delete(LDAPConnection connection, Login login, JSONObject body)
            throws LDAPException, HttpError {
        connection.delete(text(body, "dn"));
        return JSONObject.EMPTY_OBJECT;
    }

    private JSONObject password(LDAPConnection connection, Login login, JSONObject body)
            throws LDAPException, HttpError {
        String dn = text(body, "dn");
        String old = body.getFieldAsString("old");
        String fresh = text(body, "new");
        if (fresh.length() < 8) {
            throw new HttpError(422, "The password needs at least 8 characters.");
        }
        PasswordModifyExtendedResult result = (PasswordModifyExtendedResult) connection.processExtendedOperation(
                new PasswordModifyExtendedRequest("dn:" + dn, old, fresh));
        if (!result.getResultCode().equals(ResultCode.SUCCESS)) {
            // 422 rather than 401: the session is fine, the typed password is not
            throw new HttpError(422, result.getResultCode().equals(ResultCode.INVALID_CREDENTIALS)
                    ? "Incorrect current password." : describe(new LDAPException(result)));
        }
        if (DN.equals(dn, login.dn())) {
            logins.replaceAll((id, known) -> known == login ? new Login(dn, fresh, login.expires()) : known);
        }
        return JSONObject.EMPTY_OBJECT;
    }

    private static Map<String, List<String>> attributes(JSONObject body) throws HttpError {
        if (!(body.getField("attributes") instanceof JSONObject object)) {
            throw new HttpError(400, "missing attributes");
        }
        Map<String, List<String>> result = new LinkedHashMap<>();
        for (Map.Entry<String, JSONValue> field : object.getFields().entrySet()) {
            List<String> values = new ArrayList<>();
            if (field.getValue() instanceof JSONArray array) {
                for (JSONValue value : array.getValues()) {
                    if (value instanceof JSONString string && !string.stringValue().isBlank()) {
                        values.add(string.stringValue().strip());
                    }
                }
            }
            result.put(field.getKey(), values);
        }
        return result;
    }

    private static String text(JSONObject body, String name) throws HttpError {
        String value = body.getFieldAsString(name);
        if (value == null) {
            throw new HttpError(400, "missing field " + name);
        }
        return value;
    }

    // ---------------------------------------------------------------- cluster

    /** What each node says about itself. A compromised one may lie: this is a hint, not evidence. */
    private JSONObject status(LDAPConnection connection, Login login, JSONObject body) {
        List<CompletableFuture<JSONValue>> pending = nodes.stream().map(uri -> http
                .sendAsync(HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(3)).build(),
                        HttpResponse.BodyHandlers.ofString())
                .<JSONValue>thenApply(reply -> {
                    try {
                        return new JSONObject(Map.of("node", new JSONString(uri.getHost()),
                                "status", new JSONObject(reply.body())));
                    } catch (JSONException e) {
                        throw new IllegalStateException(e);
                    }
                })
                .exceptionally(e -> new JSONObject(Map.of("node", new JSONString(uri.getHost()))))).toList();
        return new JSONObject(Map.of("nodes", new JSONArray(pending.stream().map(CompletableFuture::join).toList()),
                "gateway", new JSONString(connection.getConnectedAddress()),
                "time", new JSONNumber(System.currentTimeMillis())));
    }
}
