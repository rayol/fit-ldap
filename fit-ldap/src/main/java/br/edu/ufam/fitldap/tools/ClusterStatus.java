package br.edu.ufam.fitldap.tools;

import br.edu.ufam.fitldap.Config;
import com.unboundid.util.json.JSONArray;
import com.unboundid.util.json.JSONException;
import com.unboundid.util.json.JSONObject;
import com.unboundid.util.json.JSONValue;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Prints the state of every node. With "--wait N", waits up to N seconds until every node answers,
 * every LDAP server is healthy and every replica has been audited after this command started.
 */
public final class ClusterStatus {

    private static final HttpClient HTTP = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(2)).build();

    private ClusterStatus() {
    }

    /** @return exit code: 0 if everything is healthy */
    public static int run(Config config, String[] arguments) throws InterruptedException {
        List<String> nodes = config.list("STATUS_NODES", "");
        boolean wait = arguments.length == 2 && arguments[0].equals("--wait");
        // all containers share the clock of the host
        long auditedAfter = wait ? System.currentTimeMillis() : 0;
        long deadline = System.currentTimeMillis() + (wait ? 1_000L * Integer.parseInt(arguments[1]) : 0);
        while (true) {
            Map<String, JSONObject> found = new LinkedHashMap<>();
            for (String node : nodes) {
                found.put(node.replaceFirst(":.*", ""), query(node));
            }
            boolean healthy = found.values().stream().allMatch(status -> healthy(status, auditedAfter));
            if (healthy || System.currentTimeMillis() >= deadline) {
                found.forEach((node, status) -> System.out.printf("%-10s %s%n", node, describe(status)));
                return healthy ? 0 : 1;
            }
            Thread.sleep(2_000);
        }
    }

    private static JSONObject query(String node) throws InterruptedException {
        try {
            return new JSONObject(HTTP.send(
                    HttpRequest.newBuilder(URI.create("http://" + node + "/status")).timeout(Duration.ofSeconds(3)).build(),
                    HttpResponse.BodyHandlers.ofString()).body());
        } catch (IOException | JSONException e) {
            return null;
        }
    }

    private static boolean healthy(JSONObject status, long auditedAfter) {
        if (status == null) {
            return false;
        }
        if (!"replica".equals(status.getFieldAsString("type"))) {
            return true;
        }
        return "intact".equals(status.getFieldAsString("audit"))
                && status.getFieldAsLong("auditAt") > auditedAfter
                && servers(status).stream().allMatch(server -> Boolean.TRUE.equals(server.getFieldAsBoolean("healthy")));
    }

    private static List<JSONObject> servers(JSONObject status) {
        List<JSONObject> result = new ArrayList<>();
        if (status.getField("servers") instanceof JSONArray array) {
            for (JSONValue value : array.getValues()) {
                result.add((JSONObject) value);
            }
        }
        return result;
    }

    private static String describe(JSONObject status) {
        if (status == null) {
            return "NO RESPONSE";
        }
        if (!"replica".equals(status.getFieldAsString("type"))) {
            return "served=" + status.getFieldAsLong("served") + " failed=" + status.getFieldAsLong("failed")
                    + " refused=" + status.getFieldAsLong("refused");
        }
        StringBuilder line = new StringBuilder("audit=" + status.getFieldAsString("audit")
                + " state=" + status.getFieldAsString("digest") + " recoveries=" + status.getFieldAsLong("recoveries"));
        for (JSONObject server : servers(status)) {
            line.append(' ').append(server.getFieldAsString("name")).append('=')
                    .append(Boolean.TRUE.equals(server.getFieldAsBoolean("healthy")) ? "ok" : "SET ASIDE");
        }
        String fault = status.getFieldAsString("fault");
        return line + (fault == null || fault.isEmpty() ? "" : " INJECTED FAULT: " + fault);
    }
}
