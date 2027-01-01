package br.edu.ufam.fitldap.replica;

import bftsmart.tom.MessageContext;
import bftsmart.tom.ServiceReplica;
import bftsmart.tom.server.defaultservices.DefaultReplier;
import bftsmart.tom.server.defaultservices.DefaultSingleRecoverable;
import br.edu.ufam.fitldap.Config;
import br.edu.ufam.fitldap.StatusServer;
import br.edu.ufam.fitldap.bft.BftClient;
import br.edu.ufam.fitldap.bft.BftConfig;
import br.edu.ufam.fitldap.bft.Envelope;
import br.edu.ufam.fitldap.bft.Identities;
import br.edu.ufam.fitldap.bft.PrincipalKeyLoader;
import br.edu.ufam.fitldap.replica.DirectoryStore.UnavailableException;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldif.LDIFException;
import com.unboundid.ldif.LDIFReader;
import com.unboundid.util.StaticUtils;
import com.unboundid.util.json.JSONArray;
import com.unboundid.util.json.JSONObject;
import com.unboundid.util.json.JSONValue;
import com.unboundid.util.json.JSONString;
import com.unboundid.util.json.JSONNumber;
import com.unboundid.util.json.JSONBoolean;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * SMR replica: receives requests in total order from BFT-SMaRt and executes them on its LDAP servers.
 *
 * It also audits itself. At regular intervals it asks all replicas for a digest of their state; if its
 * own differs from the one voted by 2f+1, its directory was corrupted (or missed writes) and is
 * rebuilt from the state voted by the others. This is the reactive recovery of the architecture;
 * proactive recovery consists of restarting it with an empty server, which ends up here as well.
 */
public final class ReplicaServer extends DefaultSingleRecoverable implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(ReplicaServer.class);
    private static final byte[] NOTHING = {};
    private static final int STATE_TIMEOUT_SECONDS = 60;
    /** Audits block the replicas while the directory is read; keep that below 2% of the time. */
    private static final int AUDIT_COST_FACTOR = 50;

    private final int id;
    private final DirectoryStore store;
    private final DirectoryStateMachine machine;
    private final FaultInjector faults;
    private final ServiceReplica bft;
    private final AtomicLong executed = new AtomicLong();
    private final SecureRandom random = new SecureRandom();
    private final Map<Long, List<byte[]>> localDigests = new ConcurrentHashMap<>();
    private final Map<Long, CompletableFuture<byte[]>> expectedStates = new ConcurrentHashMap<>();

    private volatile long auditMillis;
    private volatile String lastAudit = "pending";
    private volatile long lastAuditAt;
    private volatile int recoveries;
    private volatile String digest = "";
    private volatile boolean closed;
    private Thread auditor;

    public ReplicaServer(int id, Path configHome, DirectoryStore store, DirectoryStateMachine machine,
                         FaultInjector faults) {
        this.id = id;
        this.store = store;
        this.machine = machine;
        this.faults = faults;
        this.bft = new ServiceReplica(id, configHome.toString(), this, this, null, new DefaultReplier(),
                new PrincipalKeyLoader(configHome, id));
    }

    public static ReplicaServer start(Config config) throws Exception {
        int id = config.integer("REPLICA_ID", -1);
        List<String> replicas = config.list("REPLICAS", "");
        String base = Canonical.dn(config.require("BASE_DN"));
        Path secrets = Path.of(config.require("SECRETS_DIR"));
        Path work = Path.of(config.get("WORK_DIR", "/tmp/fit"));

        List<LdapBackend> servers = new ArrayList<>();
        for (String address : config.list("LDAP_SERVERS", "")) {
            servers.add(new LdapBackend(address, config.get("LDAP_BRANCH", "ou=r" + id + ",o=fit"),
                    config.get("LDAP_BIND_DN", "cn=replica" + id + ",o=fit"), config.secret("LDAP_PASSWORD")));
        }
        DirectoryStore store = new DirectoryStore(servers, base);
        store.initialize(readSeed(Path.of(config.require("SEED_FILE"))));

        AccessPolicy policy = AccessPolicy.of(
                Canonical.dn(config.get("ADMIN_GROUP", "cn=admins,ou=groups," + base)),
                config.flag("ANONYMOUS_READ", false),
                config.list("SELF_WRITABLE", "userPassword,telephoneNumber,mobile"));
        FaultInjector faults = new FaultInjector(
                config.flag("FAULT_INJECTION", false) ? work.resolve("fault") : null);

        String bind = config.get("BIND_ADDRESS", "0.0.0.0");
        int checkpoint = config.integer("CHECKPOINT_PERIOD", 5000);
        Path replicaHome = BftConfig.write(work.resolve("replica"), replicas, secrets, bind, checkpoint);
        Path auditorHome = BftConfig.write(work.resolve("auditor"), replicas, secrets.resolve("auditor"), bind,
                checkpoint);

        ReplicaServer server = new ReplicaServer(id, replicaHome, store,
                new DirectoryStateMachine(store, base, policy), faults);
        server.startAuditor(auditorHome, config.integer("AUDIT_SECONDS", 60));
        int statusPort = config.integer("STATUS_PORT", 8080);
        if (statusPort > 0) {
            StatusServer.start(statusPort, server::status);
        }
        LOG.info("Replica {} is up", id);
        return server;
    }

    public static List<Entry> readSeed(Path file) throws IOException, LDIFException, LDAPException {
        List<Entry> seed = new ArrayList<>();
        try (LDIFReader reader = new LDIFReader(file.toFile())) {
            for (Entry entry; (entry = reader.readEntry()) != null; ) {
                Entry canonical = Canonical.entry(Canonical.dn(entry.getDN()), entry.getAttributes());
                String reason = Canonical.violation(canonical);
                if (reason != null) {
                    throw new IllegalArgumentException("Invalid seed, " + entry.getDN() + ": " + reason);
                }
                seed.add(canonical);
            }
        }
        seed.sort(LdapBackend.PARENTS_FIRST);
        return seed;
    }

    // ---------------------------------------------------------------- BFT-SMaRt callbacks

    @Override
    public byte[] appExecuteOrdered(byte[] command, MessageContext context) {
        try {
            byte[] reply = execute(command, context);
            executed.incrementAndGet();
            return faults.apply(reply);
        } catch (RuntimeException e) {
            LOG.error("Ordered request discarded", e);
            return NOTHING;
        }
    }

    private byte[] execute(byte[] command, MessageContext context) {
        Envelope request = Envelope.decode(command);
        int sender = context.getSender();
        if (!machine.accept(sender, request.counter())) {
            LOG.warn("Repeated request from {} discarded", sender);
            return NOTHING;
        }
        return switch (request.kind()) {
            case LDAP, CLOSE -> Identities.isGateway(sender) ? machine.execute(request, sender,
                    new DirectoryStateMachine.Order(sender, context.getTimestamp(), context.getConsensusId()))
                    : NOTHING;
            case AUDIT -> Identities.isAuditor(sender) ? executeAudit(request) : NOTHING;
            case STATE -> Identities.isAuditor(sender) ? executeState(request) : NOTHING;
        };
    }

    @Override
    public byte[] appExecuteUnordered(byte[] command, MessageContext context) {
        try {
            Envelope request = Envelope.decode(command);
            if (request.kind() != Envelope.Kind.LDAP || !Identities.isGateway(context.getSender())) {
                return NOTHING;
            }
            executed.incrementAndGet();
            return faults.apply(machine.execute(request, context.getSender(), null));
        } catch (RuntimeException e) {
            LOG.error("Read discarded", e);
            return NOTHING;
        }
    }

    @Override
    public byte[] getSnapshot() {
        try {
            return machine.snapshot();
        } catch (UnavailableException e) {
            LOG.warn("No state for the checkpoint: {}", e.getMessage());
            return NOTHING;
        }
    }

    @Override
    public void installSnapshot(byte[] state) {
        if (state != null && state.length > 0) {
            LOG.info("Installing state received by transfer ({} bytes)", state.length);
            machine.install(state);
        }
    }

    // ---------------------------------------------------------------- audit and reactive recovery

    /** Runs in every replica at the same point of the total order. */
    private byte[] executeAudit(Envelope request) {
        long start = System.nanoTime();
        byte[] result;
        try {
            store.repair();
            result = Snapshot.digest(machine.snapshot());
            digest = StaticUtils.toHex(result).substring(0, 16);
        } catch (UnavailableException e) {
            result = NOTHING;
            digest = "";
        }
        auditMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        if (request.connectionId() == id) {
            byte[] own = result;
            localDigests.computeIfPresent(request.requestId(), (k, list) -> append(list, own));
        }
        return result;
    }

    private static List<byte[]> append(List<byte[]> list, byte[] item) {
        List<byte[]> result = new ArrayList<>(list);
        result.add(item);
        return result;
    }

    /**
     * The target blocks here, at this position of the total order, until 2f+1 replicas have sent the
     * same state; it then continues with the next request as if nothing had happened.
     */
    private byte[] executeState(Envelope request) {
        CompletableFuture<byte[]> expected =
                request.connectionId() == id ? expectedStates.get(request.requestId()) : null;
        if (expected != null) {
            try {
                machine.install(expected.get(STATE_TIMEOUT_SECONDS + 10L, TimeUnit.SECONDS));
                recoveries++;
                LOG.info("State recovered from the other replicas");
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                LOG.error("Recovery failed; will retry at the next audit", e);
            }
        }
        return getSnapshot();
    }

    public void startAuditor(Path configHome, int periodSeconds) {
        if (periodSeconds <= 0) {
            return;
        }
        auditor = new Thread(() -> {
            try (BftClient audits = new BftClient(configHome, Identities.auditor(id), 1, STATE_TIMEOUT_SECONDS, 1)) {
                Thread.sleep(random.nextLong(1_000, 1_000L * periodSeconds + 1_001));
                while (!closed) {
                    boolean consistent = audit(audits);
                    long start = System.nanoTime();
                    // checked again as it waits: audits of other replicas update the cost, and a single slow one
                    // (for example while a server is being repaired) must not hold this replica for minutes
                    while (TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start) < pause(periodSeconds, consistent)) {
                        Thread.sleep(500);
                    }
                }
            } catch (InterruptedException e) {
                LOG.debug("Audit stopped");
            }
        }, "auditor");
        auditor.setDaemon(true);
        auditor.start();
    }

    private long pause(int periodSeconds, boolean consistent) {
        long pause = Math.max(1_000L * periodSeconds, AUDIT_COST_FACTOR * auditMillis);
        return consistent ? pause : Math.min(pause, 5_000);
    }

    private boolean audit(BftClient audits) throws InterruptedException {
        long nonce = random.nextLong();
        localDigests.put(nonce, List.of());
        try {
            byte[] agreed = audits.invoke(Envelope.Kind.AUDIT, id, nonce, false, NOTHING, true);
            if (agreed == null || agreed.length == 0) {
                return finish("no quorum", false);
            }
            // the quorum may have been reached before this replica executed the request
            for (int i = 0; localDigests.get(nonce).isEmpty() && i < 10 * STATE_TIMEOUT_SECONDS; i++) {
                Thread.sleep(100);
            }
            List<byte[]> own = localDigests.get(nonce);
            if (own.isEmpty()) {
                return finish("replica lagging", false);
            }
            if (own.stream().anyMatch(mine -> Arrays.equals(mine, agreed))) {
                return finish("intact", true);
            }
        } finally {
            localDigests.remove(nonce);
        }
        LOG.warn("State differs from the one voted by 2f+1 replicas: starting recovery");
        recover(audits);
        return finish("recovered, awaiting confirmation", false);
    }

    private void recover(BftClient audits) throws InterruptedException {
        long nonce = random.nextLong();
        CompletableFuture<byte[]> state = new CompletableFuture<>();
        expectedStates.put(nonce, state);
        byte[] agreed = audits.invoke(Envelope.Kind.STATE, id, nonce, false, NOTHING, true);
        if (agreed == null || agreed.length == 0) {
            state.completeExceptionally(new IllegalStateException("no quorum for the state"));
        } else {
            state.complete(agreed);
        }
        // left in the map for a while: the request may still be waiting in the execution queue
        CompletableFuture.delayedExecutor(5, TimeUnit.MINUTES).execute(() -> expectedStates.remove(nonce));
    }

    private boolean finish(String result, boolean consistent) {
        lastAudit = result;
        lastAuditAt = System.currentTimeMillis();
        LOG.debug("Audit: {}", result);
        return consistent;
    }

    // ---------------------------------------------------------------- status

    public JSONObject status() {
        List<JSONValue> servers = new ArrayList<>();
        for (LdapBackend server : store.servers()) {
            servers.add(new JSONObject(Map.of(
                    "name", new JSONString(server.name()),
                    "healthy", new JSONBoolean(store.isHealthy(server)))));
        }
        Map<String, JSONValue> fields = new LinkedHashMap<>();
        fields.put("type", new JSONString("replica"));
        fields.put("id", new JSONNumber(id));
        fields.put("runtime", new JSONString(System.getProperty("java.vm.name") + " " + System.getProperty("java.version")));
        fields.put("executed", new JSONNumber(executed.get()));
        fields.put("sessions", new JSONNumber(machine.sessionCount()));
        fields.put("servers", new JSONArray(servers));
        fields.put("audit", new JSONString(lastAudit));
        fields.put("auditAt", new JSONNumber(lastAuditAt));
        fields.put("digest", new JSONString(digest));
        fields.put("recoveries", new JSONNumber(recoveries));
        fields.put("fault", new JSONString(faults.mode()));
        return new JSONObject(fields);
    }

    public int recoveries() {
        return recoveries;
    }

    public String lastAudit() {
        return lastAudit;
    }

    @Override
    public void close() {
        closed = true;
        if (auditor != null) {
            auditor.interrupt();
        }
        bft.kill();
    }
}
