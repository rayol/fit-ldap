package br.edu.ufam.fitldap.tools;

import br.edu.ufam.fitldap.Config;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchScope;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * Throughput evaluation of section 3.1 of the paper: N simultaneous clients, each performing a number
 * of searches that return a payload of 1 to 512 bytes, repeated several times.
 */
public final class Benchmark {

    private Benchmark() {
    }

    public static void run(Config config) throws Exception {
        String host = config.get("LDAP_HOST", "gateway1");
        int port = config.integer("LDAP_PORT", 389);
        String base = config.require("BASE_DN");
        String user = config.get("BENCH_USER", "uid=admin,ou=people," + base);
        String password = config.secret("BENCH_PASSWORD");
        List<Integer> clients = config.list("BENCH_CLIENTS", "10,25,50,100").stream().map(Integer::valueOf).toList();
        List<Integer> sizes = config.list("BENCH_SIZES", "1,32,64,128,256,488,512").stream()
                .map(Integer::valueOf).toList();
        int operations = config.integer("BENCH_OPERATIONS", 1000);
        int runs = config.integer("BENCH_RUNS", 5);
        int entries = config.integer("BENCH_ENTRIES", 0);

        String branch = "ou=benchmark," + base;
        Callable<LDAPConnection> connect = () -> new LDAPConnection(host, port, user, password);
        try (LDAPConnection admin = connect.call()) {
            addIfMissing(admin, new Entry(branch, new Attribute("objectClass", "organizationalUnit"),
                    new Attribute("ou", "benchmark")));
            for (int size : sizes) {
                addIfMissing(admin, new Entry("ou=s" + size + "," + branch,
                        new Attribute("objectClass", "organizationalUnit"), new Attribute("ou", "s" + size),
                        new Attribute("description", "x".repeat(size))));
            }
        }
        populate(connect, branch, entries);

        System.out.println("clients,bytes,run,searches_per_second,latency_p50_ms,latency_p99_ms");
        for (int n : clients) {
            for (int size : sizes) {
                double total = 0;
                for (int run = 1; run <= runs; run++) {
                    long[] latencies = new long[n * operations];
                    double throughput = measure(connect, "ou=s" + size + "," + branch, n, operations, latencies);
                    total += throughput;
                    System.out.printf(java.util.Locale.ROOT, "%d,%d,%d,%.1f,%.2f,%.2f%n", n, size, run, throughput,
                            latencies[latencies.length / 2] / 1e6, latencies[(int) (latencies.length * 0.99)] / 1e6);
                }
                System.err.printf("%3d clients, %3d bytes: %7.1f searches/s (mean of %d)%n", n, size, total / runs, runs);
            }
        }
    }

    private static double measure(Callable<LDAPConnection> connect, String dn, int clients, int operations,
                                  long[] latencies) throws Exception {
        List<LDAPConnection> connections = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(clients)) {
            for (int i = 0; i < clients; i++) {
                connections.add(connect.call());
            }
            List<Callable<Void>> tasks = new ArrayList<>();
            for (int i = 0; i < clients; i++) {
                int client = i;
                tasks.add(() -> {
                    for (int op = 0; op < operations; op++) {
                        long start = System.nanoTime();
                        var result = connections.get(client).search(dn, SearchScope.BASE, "(objectClass=*)", "description");
                        if (result.getEntryCount() != 1) {
                            throw new IllegalStateException("incomplete reply");
                        }
                        latencies[client * operations + op] = System.nanoTime() - start;
                    }
                    return null;
                });
            }
            long start = System.nanoTime();
            for (Future<Void> done : pool.invokeAll(tasks)) {
                done.get();
            }
            double seconds = (System.nanoTime() - start) / 1e9;
            Arrays.sort(latencies);
            return clients * operations / seconds;
        } finally {
            connections.forEach(LDAPConnection::close);
        }
    }

    /** The paper uses 45000 entries per server. */
    private static void populate(Callable<LDAPConnection> connect, String branch, int entries) throws Exception {
        int threads = 16;
        List<Callable<Void>> tasks = new ArrayList<>();
        for (int t = 0; t < threads; t++) {
            int first = t;
            tasks.add(() -> {
                try (LDAPConnection connection = connect.call()) {
                    for (int i = first; i < entries; i += threads) {
                        addIfMissing(connection, new Entry("uid=bench" + i + "," + branch,
                                new Attribute("objectClass", "inetOrgPerson"), new Attribute("uid", "bench" + i),
                                new Attribute("cn", "User " + i), new Attribute("sn", "Benchmark")));
                    }
                }
                return null;
            });
        }
        if (entries > 0) {
            System.err.println("Creating " + entries + " entries...");
            try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
                for (Future<Void> done : pool.invokeAll(tasks)) {
                    done.get();
                }
            }
        }
    }

    private static void addIfMissing(LDAPConnection connection, Entry entry) throws LDAPException {
        try {
            connection.add(entry);
        } catch (LDAPException e) {
            if (!e.getResultCode().equals(ResultCode.ENTRY_ALREADY_EXISTS)) {
                throw e;
            }
        }
    }
}
