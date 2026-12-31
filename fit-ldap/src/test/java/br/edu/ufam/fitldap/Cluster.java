package br.edu.ufam.fitldap;

import br.edu.ufam.fitldap.gateway.GatewayServer;
import br.edu.ufam.fitldap.replica.ReplicaServer;
import br.edu.ufam.fitldap.tools.Provision;
import com.unboundid.ldap.listener.Base64PasswordEncoderOutputFormatter;
import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.ldap.listener.SaltedMessageDigestInMemoryPasswordEncoder;
import com.unboundid.ldap.sdk.FailoverServerSet;
import com.unboundid.ldap.sdk.LDAPConnection;

import java.io.IOException;
import java.net.ServerSocket;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/** A whole installation (4 replicas, 4 LDAP servers, 2 gateways) in a single process. */
final class Cluster implements AutoCloseable {

    static final String BASE = "dc=fit,dc=example";
    static final String ADMIN = "uid=admin,ou=people," + BASE;
    static final String ADMIN_PASSWORD = "admin-password";
    static final int N = 4;

    final Path home;
    final ReplicaServer[] replicas = new ReplicaServer[N];
    final InMemoryDirectoryServer[] servers = new InMemoryDirectoryServer[N];
    final GatewayServer[] gateways = new GatewayServer[2];
    final int[] ldapPorts = new int[2];
    private final int[] serverPorts = new int[N];
    private final List<String> addresses = new ArrayList<>();

    private final int checkpointPeriod;

    Cluster(Path home) throws Exception {
        this(home, 50);
    }

    Cluster(Path home, int checkpointPeriod) throws Exception {
        this.home = home;
        this.checkpointPeriod = checkpointPeriod;
        Provision.run(home.resolve("deploy"), N, 2, BASE, List.of("localhost"), ADMIN_PASSWORD);
        for (int i = 0; i < N; i++) {
            addresses.add("127.0.0.1:" + freePair());
            serverPorts[i] = freePort();
            startServer(i);
        }
        try (ExecutorService pool = Executors.newFixedThreadPool(N)) {
            List<Future<?>> starting = new ArrayList<>();
            for (int i = 0; i < N; i++) {
                int id = i;
                starting.add(pool.submit(() -> {
                    startReplica(id);
                    return null;
                }));
            }
            for (Future<?> future : starting) {
                future.get();
            }
        }
        for (int g = 0; g < gateways.length; g++) {
            ldapPorts[g] = freePort();
            gateways[g] = GatewayServer.start(new Config(Map.of("GATEWAY_ID", "" + (g + 1),
                    "SECRETS_DIR", home.resolve("deploy/gateway" + (g + 1)).toString(),
                    "WORK_DIR", home.resolve("work/gateway" + g).toString(), "REPLICAS", String.join(",", addresses),
                    "LDAP_PORT", "" + ldapPorts[g], "LDAPS_PORT", "" + freePort(), "STATUS_PORT", "0",
                    "PROXIES", "8", "BFT_TIMEOUT_SECONDS", "10")));
        }
    }

    /** Starts an empty LDAP server holding only the branches of its two replicas. */
    void startServer(int i) throws Exception {
        InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig("o=fit");
        config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("ldap", serverPorts[i]));
        config.setSchema(null); // as lenient as possible: validation is up to the replicas
        config.setPasswordEncoders(null, new SaltedMessageDigestInMemoryPasswordEncoder("{SSHA512}",
                Base64PasswordEncoderOutputFormatter.getInstance(), MessageDigest.getInstance("SHA-512"), 8, true, true));
        for (int r : Provision.clientsOf(i, N)) {
            config.addAdditionalBindCredentials("cn=replica" + r + ",o=fit",
                    Files.readString(home.resolve("deploy/ldap" + i + "/replica" + r + "-password")));
        }
        servers[i] = new InMemoryDirectoryServer(config);
        servers[i].add("dn: o=fit", "objectClass: organization", "o: fit");
        for (int r : Provision.clientsOf(i, N)) {
            servers[i].add("dn: ou=r" + r + ",o=fit", "objectClass: organizationalUnit", "ou: r" + r);
        }
        servers[i].startListening();
    }

    void startReplica(int id) throws Exception {
        Map<String, String> env = new HashMap<>(Map.of("REPLICA_ID", "" + id, "BASE_DN", BASE,
                "SECRETS_DIR", home.resolve("deploy/replica" + id).toString(),
                "WORK_DIR", work(id).toString(), "REPLICAS", String.join(",", addresses),
                "LDAP_SERVERS", "a=127.0.0.1:" + serverPorts[id] + ",b=127.0.0.1:" + serverPorts[id ^ 1],
                "LDAP_PASSWORD_FILE", home.resolve("deploy/replica" + id + "/ldap-password").toString(),
                "SEED_FILE", home.resolve("deploy/public/seed.ldif").toString(),
                "BIND_ADDRESS", "127.0.0.1", "STATUS_PORT", "0"));
        env.put("AUDIT_SECONDS", "2");
        env.put("CHECKPOINT_PERIOD", "" + checkpointPeriod);
        env.put("FAULT_INJECTION", "true");
        replicas[id] = ReplicaServer.start(new Config(env));
    }

    Path work(int id) {
        return home.resolve("work/replica" + id);
    }

    void fault(int id, String mode) throws Exception {
        Files.writeString(work(id).resolve("fault"), mode);
        Thread.sleep(1_000);
    }

    List<String> replicaAddresses() {
        return addresses;
    }

    /** Connects through the first gateway that answers. */
    LDAPConnection connect(String dn, String password) throws Exception {
        LDAPConnection connection =
                new FailoverServerSet(new String[]{"localhost", "localhost"}, ldapPorts).getConnection();
        connection.getConnectionOptions().setResponseTimeoutMillis(60_000);
        if (dn != null) {
            try {
                connection.bind(dn, password);
            } catch (Exception e) {
                connection.close();
                throw e;
            }
        }
        return connection;
    }

    LDAPConnection admin() throws Exception {
        return connect(ADMIN, ADMIN_PASSWORD);
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0)) {
            return socket.getLocalPort();
        }
    }

    /** A free port whose successor is free too. */
    private static int freePair() throws IOException {
        while (true) {
            int port = freePort();
            try (ServerSocket ignored = new ServerSocket(port + 1)) {
                return port;
            } catch (IOException e) {
                // try another one
            }
        }
    }

    @Override
    public void close() {
        for (GatewayServer gateway : gateways) {
            gateway.close();
        }
        for (ReplicaServer replica : replicas) {
            replica.close();
        }
        for (InMemoryDirectoryServer server : servers) {
            server.shutDown(true);
        }
    }
}
