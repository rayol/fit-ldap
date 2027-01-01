package br.edu.ufam.fitldap.gateway;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/** Defence barrier of the gateway: limits what a single client address can demand from the replicas. */
final class Firewall {

    private static final long WINDOW_MILLIS = 60_000;
    private static final int MAX_TRACKED = 50_000;

    private final int maxConnections;
    private final int requestsPerSecond;
    private final int maxBindFailures;
    private final Map<String, Integer> connections = new ConcurrentHashMap<>();
    private final Map<String, Bucket> buckets = new ConcurrentHashMap<>();
    private final Map<String, Failures> failures = new ConcurrentHashMap<>();

    private record Bucket(double tokens, long at) {
    }

    private record Failures(int count, long since) {
    }

    Firewall(int maxConnections, int requestsPerSecond, int maxBindFailures) {
        this.maxConnections = maxConnections;
        this.requestsPerSecond = requestsPerSecond;
        this.maxBindFailures = maxBindFailures;
    }

    boolean connect(String address) {
        return connections.merge(address, 1, Integer::sum) <= maxConnections;
    }

    void disconnect(String address) {
        connections.computeIfPresent(address, (k, n) -> n <= 1 ? null : n - 1);
    }

    /** Token bucket holding one second's worth of requests. */
    boolean allowRequest(String address) {
        long now = System.nanoTime();
        limitSize(buckets);
        Bucket updated = buckets.compute(address, (k, old) -> {
            double tokens = old == null ? requestsPerSecond
                    : Math.min(requestsPerSecond, Math.max(old.tokens(), 0) + (now - old.at()) / 1e9 * requestsPerSecond);
            return new Bucket(tokens - 1, now);
        });
        return updated.tokens() >= 0;
    }

    /** Counted per address and user, so that guessing one password does not lock out everybody behind a NAT. */
    boolean allowBind(String address, String dn) {
        Failures seen = failures.get(key(address, dn));
        return seen == null || seen.count() < maxBindFailures
                || System.currentTimeMillis() - seen.since() > WINDOW_MILLIS;
    }

    void bindResult(String address, String dn, boolean success) {
        limitSize(failures);
        failures.compute(key(address, dn), (k, old) -> {
            if (success) {
                return null;
            }
            long now = System.currentTimeMillis();
            return old == null || now - old.since() > WINDOW_MILLIS ? new Failures(1, now)
                    : new Failures(old.count() + 1, old.since());
        });
    }

    private static String key(String address, String dn) {
        return address + "|" + dn.toLowerCase(java.util.Locale.ROOT).replace(" ", "");
    }

    private static void limitSize(Map<?, ?> map) {
        if (map.size() > MAX_TRACKED) {
            map.clear();
        }
    }
}
