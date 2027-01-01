package br.edu.ufam.fitldap.tools;

import br.edu.ufam.fitldap.Config;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.SearchScope;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Throughput evaluation of section 3.1 of the paper: N simultaneous clients, each performing a number of
 * operations on entries with a payload of 1 to 512 bytes, repeated several times. The paper measures searches;
 * here it can also be entries added, modified and deleted. {@link #load} keeps a constant load instead, and
 * prints one line per second, to show what a fault does to the service.
 */
public final class Benchmark {

    private static final List<String> TYPES = List.of("search", "add", "modify", "delete");
    /** Untimed operations of each client before the first measurement, while the JVMs compile the code. */
    private static final int WARM_UP = 200;

    private final LoadClient client;
    /** Names of the entries of this process, so that leftovers of an interrupted one do not get in the way. */
    private final String prefix = Long.toString(System.currentTimeMillis(), 36);
    private final AtomicReference<LDAPException> lastError = new AtomicReference<>();

    private interface Operation {
        void run(LDAPConnection connection, int client, int number) throws LDAPException;
    }

    private record Result(double perSecond, double p50, double p99, int errors) {
    }

    private Benchmark(LoadClient client) {
        this.client = client;
    }

    public static void run(Config config) throws Exception {
        new Benchmark(new LoadClient(config)).evaluate(config);
    }

    public static void load(Config config) throws Exception {
        new Benchmark(new LoadClient(config)).constantLoad(config);
    }

    private void evaluate(Config config) throws Exception {
        List<String> types = config.list("BENCH_TYPES", "search");
        if (types.isEmpty() || !TYPES.containsAll(types)) {
            throw new IllegalArgumentException("BENCH_TYPES accepts " + String.join(",", TYPES));
        }
        List<Integer> clients = numbers(config, "BENCH_CLIENTS", "10,25,50,100");
        List<Integer> sizes = numbers(config, "BENCH_SIZES", "1,32,64,128,256,488,512");
        int operations = config.integer("BENCH_OPERATIONS", 1000);
        int runs = config.integer("BENCH_RUNS", 5);

        prepare(sizes, clients.stream().mapToInt(Integer::intValue).max().orElseThrow());
        int entries = config.integer("BENCH_ENTRIES", 0);
        if (entries > 0) {
            Populate.add(client, entries);
        }
        for (String type : types) {
            if (!type.equals("delete")) {
                measure(operation(type, sizes.getFirst(), "warm"), clients.getFirst(), Math.min(operations, WARM_UP));
            }
        }

        System.out.println("operation,clients,bytes,run,operations_per_second,latency_p50_ms,latency_p99_ms,errors");
        int round = 0;
        for (int n : clients) {
            for (int size : sizes) {
                for (int run = 1; run <= runs; run++) {
                    String batch = Integer.toString(++round);
                    for (String type : List.of("search", "modify")) {
                        if (types.contains(type)) {
                            print(type, n, size, run, measure(operation(type, size, batch), n, operations));
                        }
                    }
                    // what one adds the other deletes, so the directory keeps its size from run to run
                    if (types.contains("add") || types.contains("delete")) {
                        Result added = measure(operation("add", size, batch), n, operations);
                        Result deleted = measure(operation("delete", size, batch), n, operations);
                        if (types.contains("add")) {
                            print("add", n, size, run, added);
                        }
                        if (types.contains("delete")) {
                            print("delete", n, size, run, deleted);
                        }
                    }
                }
            }
        }
        clean();
        reportErrors();
    }

    private static List<Integer> numbers(Config config, String name, String fallback) {
        List<Integer> result = config.list(name, fallback).stream().map(Integer::valueOf).toList();
        if (result.isEmpty() || result.stream().anyMatch(n -> n < 1)) {
            throw new IllegalArgumentException(name + " must list positive numbers");
        }
        return result;
    }

    private static void print(String type, int clients, int size, int run, Result result) {
        System.out.printf(Locale.ROOT, "%s,%d,%d,%d,%.1f,%.2f,%.2f,%d%n", type, clients, size, run,
                result.perSecond(), result.p50(), result.p99(), result.errors());
    }

    private void reportErrors() {
        LDAPException error = lastError.get();
        if (error != null) {
            System.err.println("Some operations failed; the last one with: " + error.getResultCode() + " "
                    + error.getMessage());
        }
    }

    /** One entry of each size to search for, and one for each client to modify. */
    private void prepare(List<Integer> sizes, int clients) throws LDAPException {
        try (LDAPConnection connection = client.connect()) {
            LoadClient.addIfMissing(connection, LoadClient.unit("benchmark", client.base));
            clean(connection);
            for (int size : sizes) {
                LoadClient.addIfMissing(connection, LoadClient.unit("s" + size, client.branch, payload('x', size)));
            }
            for (int i = 0; i < clients; i++) {
                LoadClient.addIfMissing(connection, LoadClient.unit("c" + i, client.branch, payload('x', 1)));
            }
        }
    }

    private void clean() throws LDAPException {
        try (LDAPConnection connection = client.connect()) {
            clean(connection);
        }
    }

    /** Removes what "add" left behind: by the warm-up, or by an evaluation that was interrupted. */
    private void clean(LDAPConnection connection) throws LDAPException {
        for (var entry : connection.search(client.branch, SearchScope.ONE, "(objectClass=person)", "1.1").getSearchEntries()) {
            LoadClient.deleteIfPresent(connection, entry.getDN());
        }
    }

    private static Attribute payload(char letter, int size) {
        return new Attribute("description", String.valueOf(letter).repeat(size));
    }

    private Operation operation(String type, int size, String batch) {
        return switch (type) {
            case "search" -> (connection, who, number) -> {
                var found = connection.search("ou=s" + size + "," + client.branch, SearchScope.BASE,
                        "(objectClass=*)", "description");
                if (found.getEntryCount() != 1) {
                    throw new IllegalStateException("incomplete reply");
                }
            };
            // the letter alternates, so that every modification changes something
            case "modify" -> (connection, who, number) -> connection.modify("ou=c" + who + "," + client.branch,
                    new Modification(ModificationType.REPLACE, "description",
                            String.valueOf((char) ('a' + number % 26)).repeat(size)));
            case "add" -> (connection, who, number) -> connection.add(new Entry(name(batch, who, number),
                    new Attribute("objectClass", "person"), new Attribute("sn", "Benchmark"), payload('x', size)));
            case "delete" -> (connection, who, number) -> connection.delete(name(batch, who, number));
            default -> throw new IllegalArgumentException(type);
        };
    }

    private String name(String batch, int who, int number) {
        return "cn=" + prefix + "-" + batch + "-" + who + "-" + number + "," + client.branch;
    }

    /** Counts only the operations that succeeded; the time includes the ones that failed. */
    private Result measure(Operation operation, int clients, int operations) throws Exception {
        List<LDAPConnection> connections = new ArrayList<>();
        long[][] latencies = new long[clients][operations];
        int[] completed = new int[clients];
        try (ExecutorService pool = Executors.newFixedThreadPool(clients)) {
            for (int i = 0; i < clients; i++) {
                connections.add(client.connect());
            }
            List<Future<?>> tasks = new ArrayList<>();
            long start = System.nanoTime();
            for (int i = 0; i < clients; i++) {
                int who = i;
                tasks.add(pool.submit(() -> {
                    for (int number = 0; number < operations; number++) {
                        long before = System.nanoTime();
                        if (attempt(operation, connections, who, number)) {
                            latencies[who][completed[who]++] = System.nanoTime() - before;
                        }
                    }
                }));
            }
            await(pool, tasks);
            double seconds = (System.nanoTime() - start) / 1e9;
            long[] sorted = new long[Arrays.stream(completed).sum()];
            int at = 0;
            for (int i = 0; i < clients; i++) {
                System.arraycopy(latencies[i], 0, sorted, at, completed[i]);
                at += completed[i];
            }
            Arrays.sort(sorted);
            return new Result(sorted.length / seconds, percentile(sorted, 0.5), percentile(sorted, 0.99),
                    clients * operations - sorted.length);
        } finally {
            connections.forEach(LDAPConnection::close);
        }
    }

    private static void await(ExecutorService pool, List<Future<?>> tasks) throws Exception {
        try {
            for (Future<?> task : tasks) {
                task.get();
            }
        } catch (ExecutionException e) {
            pool.shutdownNow();
            throw e;
        }
    }

    private static double percentile(long[] sorted, double fraction) {
        return sorted.length == 0 ? 0 : sorted[(int) ((sorted.length - 1) * fraction)] / 1e6;
    }

    /** Runs one operation, connecting again if the previous failure cost the connection. */
    private boolean attempt(Operation operation, List<LDAPConnection> connections, int who, int number) {
        try {
            if (!connections.get(who).isConnected()) {
                connections.set(who, client.connect());
            }
            operation.run(connections.get(who), who, number);
            return true;
        } catch (LDAPException e) {
            lastError.set(e);
            if (!e.getResultCode().isConnectionUsable()) {
                connections.get(who).close();
            }
            return false;
        }
    }

    /** One bucket per second. An operation counts in the second in which it ended. */
    private void constantLoad(Config config) throws Exception {
        String type = config.get("BENCH_TYPES", "search");
        if (!List.of("search", "modify").contains(type)) {
            throw new IllegalArgumentException("a constant load is made of search or modify");
        }
        int clients = numbers(config, "BENCH_CLIENTS", "25").getFirst();
        int size = numbers(config, "BENCH_SIZES", "488").getFirst();
        int duration = config.integer("BENCH_SECONDS", 60);
        prepare(List.of(size), clients);
        Operation operation = operation(type, size, "load");
        measure(operation, clients, WARM_UP);

        int[] done = new int[duration];
        int[] errors = new int[duration];
        double[] slowest = new double[duration];
        List<LDAPConnection> connections = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(clients)) {
            for (int i = 0; i < clients; i++) {
                connections.add(client.connect());
            }
            List<Future<?>> tasks = new ArrayList<>();
            System.out.println("second,operations_per_second,slowest_ms,errors");
            long start = System.nanoTime();
            long end = start + duration * 1_000_000_000L;
            for (int i = 0; i < clients; i++) {
                int who = i;
                tasks.add(pool.submit(() -> {
                    for (int number = 0; System.nanoTime() < end; number++) {
                        long before = System.nanoTime();
                        boolean success = attempt(operation, connections, who, number);
                        long now = System.nanoTime();
                        int second = (int) ((now - start) / 1_000_000_000L);
                        if (second < duration) {
                            synchronized (done) {
                                (success ? done : errors)[second]++;
                                slowest[second] = Math.max(slowest[second], (now - before) / 1e6);
                            }
                        }
                        if (!success) {
                            pause();
                        }
                    }
                }));
            }
            for (int second = 0; second < duration; second++) {
                long wait = start + (second + 1) * 1_000_000_000L - System.nanoTime();
                if (wait > 0) {
                    Thread.sleep(wait / 1_000_000L + 1);
                }
                synchronized (done) {
                    System.out.printf(Locale.ROOT, "%d,%d,%.1f,%d%n", second + 1, done[second], slowest[second], errors[second]);
                }
            }
            await(pool, tasks);
        } finally {
            connections.forEach(LDAPConnection::close);
        }
        reportErrors();
    }

    /** A gateway that is down refuses at once: without a pause, failures would flood it. */
    private static void pause() {
        try {
            Thread.sleep(100);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }
}
