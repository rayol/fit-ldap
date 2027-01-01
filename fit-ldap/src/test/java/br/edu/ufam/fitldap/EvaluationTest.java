package br.edu.ufam.fitldap;

import br.edu.ufam.fitldap.tools.Benchmark;
import br.edu.ufam.fitldap.tools.Populate;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.SearchScope;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

/** The evaluation tools, whose output the lab draws. */
class EvaluationTest {

    @TempDir
    static Path home;
    private static Cluster cluster;

    private interface Tool {
        void run() throws Exception;
    }

    @BeforeAll
    static void start() throws Exception {
        cluster = new Cluster(home);
    }

    @AfterAll
    static void stop() {
        cluster.close();
    }

    private static Config config(Map<String, String> more) {
        Map<String, String> values = new HashMap<>(more);
        values.put("BASE_DN", Cluster.BASE);
        values.put("BENCH_PASSWORD", Cluster.ADMIN_PASSWORD);
        values.put("LDAP_HOST", "localhost:" + cluster.ldapPorts[0] + ",localhost:" + cluster.ldapPorts[1]);
        return new Config(values);
    }

    /** The replicas log to the same output, as they run in this process; their lines are left out. */
    private static List<String[]> csv(Tool tool) throws Exception {
        PrintStream original = System.out;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        System.setOut(new PrintStream(output, true, StandardCharsets.UTF_8));
        try {
            tool.run();
        } finally {
            System.setOut(original);
        }
        return output.toString(StandardCharsets.UTF_8).lines()
                .filter(line -> line.matches("[a-z]+,[a-z0-9_,.]+|[0-9]+,[0-9.,]+")).map(line -> line.split(",")).toList();
    }

    private static int count(String base, String filter) throws Exception {
        try (LDAPConnection admin = cluster.admin()) {
            return admin.search(base, SearchScope.SUB, filter, "1.1").getEntryCount();
        }
    }

    @Test
    void everyKindOfOperationIsMeasuredAndLeavesNothingBehind() throws Exception {
        List<String[]> lines = csv(() -> Benchmark.run(config(Map.of("BENCH_TYPES", "search,add,modify,delete",
                "BENCH_CLIENTS", "2,3", "BENCH_SIZES", "1,64", "BENCH_OPERATIONS", "5", "BENCH_RUNS", "2"))));
        assertEquals("operation,clients,bytes,run,operations_per_second,latency_p50_ms,latency_p99_ms,errors",
                String.join(",", lines.getFirst()));
        List<String[]> rows = lines.subList(1, lines.size());
        assertEquals(4 * 2 * 2 * 2, rows.size());
        assertEquals(4 * 2 * 2 * 2, rows.stream().map(row -> String.join(",", List.of(row).subList(0, 4)))
                .collect(Collectors.toSet()).size());
        for (String[] row : rows) {
            assertTrue(Double.parseDouble(row[4]) > 0 && Double.parseDouble(row[5]) > 0, String.join(",", row));
            assertEquals("0", row[7], String.join(",", row));
        }
        assertEquals(0, count("ou=benchmark," + Cluster.BASE, "(objectClass=person)"));
    }

    @Test
    void peopleAreCreatedOnceAndRemoved() throws Exception {
        Populate.run(config(Map.of()), new String[]{"add", "40"});
        Populate.run(config(Map.of()), new String[]{"add", "50"});
        assertEquals(50, count("ou=people," + Cluster.BASE, "(uid=user*)"));
        try (LDAPConnection admin = cluster.admin()) {
            admin.delete("uid=user000007,ou=people," + Cluster.BASE);
        }
        Populate.run(config(Map.of()), new String[]{"clear"});
        assertEquals(0, count("ou=people," + Cluster.BASE, "(uid=user*)"));
        assertEquals(1, count("ou=people," + Cluster.BASE, "(uid=admin)"));
    }

    @Test
    void constantLoadReportsEverySecond() throws Exception {
        List<String[]> lines = csv(() -> Benchmark.load(config(Map.of("BENCH_TYPES", "modify", "BENCH_CLIENTS", "2",
                "BENCH_SIZES", "8", "BENCH_SECONDS", "3"))));
        assertEquals(List.of("second", "1", "2", "3"), lines.stream().map(line -> line[0]).toList());
        assertTrue(lines.subList(1, 4).stream().mapToInt(line -> Integer.parseInt(line[1])).sum() > 0);
        assertTrue(lines.subList(1, 4).stream().allMatch(line -> line[3].equals("0")));
    }
}
