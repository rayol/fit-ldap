package br.edu.ufam.fitldap.replica;

import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.RDN;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchScope;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/**
 * The LDAP servers of a replica, in order of preference. Reads go to the first healthy one; writes go
 * to all, so a standby can take over at any moment. A server that fails is set aside until it has been
 * brought up to date, because it may have missed or half applied a write.
 */
public final class DirectoryStore implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(DirectoryStore.class);

    /** The audit holds the total order, so it does not wait longer than this for a standby that gives no sign. */
    private static final int PROBE_MILLIS = 1_000;

    /** No server of this replica can answer; the other replicas will outvote it. */
    public static final class UnavailableException extends Exception {
        UnavailableException() {
            super("no LDAP server available", null, false, false);
        }
    }

    private interface Read<T> {
        T apply(LdapBackend server) throws LDAPException;
    }

    private interface Write {
        void apply(LdapBackend server) throws LDAPException;
    }

    private final List<LdapBackend> servers;
    private final String base;
    private final Set<LdapBackend> stale = ConcurrentHashMap.newKeySet();
    /** The last server set aside is the only one known to hold every write that succeeded. */
    private volatile LdapBackend lastInUse;
    /** Pings still without an answer, or whose answer came too late for the audit that sent them. */
    private final Map<LdapBackend, CompletableFuture<Void>> probes = new HashMap<>();

    public DirectoryStore(List<LdapBackend> servers, String base) {
        this.servers = List.copyOf(servers);
        this.base = base;
    }

    /** Waits for a server and makes sure all of them start from the same tree. */
    public void initialize(List<Entry> seed) throws InterruptedException {
        LdapBackend source = null;
        List<Entry> content = List.of();
        while (source == null) {
            for (LdapBackend server : servers) {
                try {
                    List<Entry> found = server.dump(base);
                    if (source == null || content.isEmpty() && !found.isEmpty()) {
                        source = server;
                        content = found;
                    }
                } catch (LDAPException e) {
                    LOG.info("Waiting for {}: {}", server.name(), e.getResultCode());
                }
            }
            if (source == null) {
                Thread.sleep(2_000);
            }
        }
        LOG.info("Initial state: {}", content.isEmpty() ? "seed" : source.name());
        replaceAll(content.isEmpty() ? seed : content);
        while (servers.size() == stale.size()) {
            Thread.sleep(2_000);
            replaceAll(content.isEmpty() ? seed : content);
        }
    }

    public Entry get(String dn) throws UnavailableException {
        return read(server -> server.get(dn));
    }

    public List<Entry> search(String searchBase, SearchScope scope, Filter filter) throws UnavailableException {
        return read(server -> server.search(searchBase, scope, filter));
    }

    public boolean hasChildren(String dn) throws UnavailableException {
        List<Entry> children = search(dn, SearchScope.ONE, Filter.createPresenceFilter("objectClass"));
        return children != null && !children.isEmpty();
    }

    public boolean verifyPassword(String dn, String password) throws UnavailableException {
        return read(server -> server.verifyPassword(dn, password));
    }

    public List<Entry> dump() throws UnavailableException {
        return read(server -> server.dump(base));
    }

    public void add(Entry entry) throws UnavailableException {
        write(server -> server.add(entry));
    }

    public void update(Entry current, Entry desired) throws UnavailableException {
        write(server -> server.update(current, desired));
    }

    public void delete(String dn) throws UnavailableException {
        write(server -> server.delete(dn));
    }

    public void rename(String dn, RDN rdn, boolean deleteOld, String superior) throws UnavailableException {
        write(server -> server.rename(dn, rdn, deleteOld, superior));
    }

    private <T> T read(Read<T> operation) throws UnavailableException {
        for (LdapBackend server : servers) {
            if (!stale.contains(server)) {
                try {
                    return operation.apply(server);
                } catch (LDAPException e) {
                    setAside(server, e);
                }
            }
        }
        throw new UnavailableException();
    }

    /** Writes were already validated, so any error is the server's fault rather than the client's. */
    private void write(Write operation) throws UnavailableException {
        boolean done = false;
        for (LdapBackend server : servers) {
            if (!stale.contains(server)) {
                try {
                    operation.apply(server);
                    done = true;
                } catch (LDAPException e) {
                    setAside(server, e);
                }
            }
        }
        if (!done) {
            throw new UnavailableException();
        }
    }

    private void setAside(LdapBackend server, LDAPException e) {
        if (stale.add(server)) {
            lastInUse = server;
            LOG.warn("{} set aside: {} {}", server.name(), e.getResultCode(), e.getMessage());
        }
    }

    /** Brings servers that were set aside, or whose content differs from the primary, up to date. */
    public synchronized void repair() throws UnavailableException {
        if (stale.size() == servers.size()) {
            readmitLastInUse();
        }
        if (servers.size() == 1) {
            return; // with a single server only the other replicas can provide the state
        }
        List<Entry> content = dump();
        for (LdapBackend server : servers) {
            try {
                if (stale.contains(server)) {
                    probe(server);
                }
                if (align(server, content) > 0 || stale.contains(server)) {
                    LOG.info("{} is up to date with the replica", server.name());
                }
                stale.remove(server);
            } catch (LDAPException e) {
                setAside(server, e);
            }
        }
    }

    /** A server that answers late is readmitted by the next audit, which finds the answer waiting. */
    private void probe(LdapBackend server) throws LDAPException {
        CompletableFuture<Void> probe = probes.get(server);
        if (probe == null || probe.isCompletedExceptionally()) {
            CompletableFuture<Void> started = new CompletableFuture<>();
            Thread.ofPlatform().daemon().name("probe " + server.name()).start(() -> {
                try {
                    server.ping();
                    started.complete(null);
                } catch (LDAPException | RuntimeException e) {
                    started.completeExceptionally(e);
                }
            });
            probes.put(server, started);
            probe = started;
        }
        try {
            probe.get(PROBE_MILLIS, TimeUnit.MILLISECONDS);
            probes.remove(server);
        } catch (TimeoutException e) {
            throw new LDAPException(ResultCode.TIMEOUT, "no answer yet");
        } catch (ExecutionException e) {
            throw e.getCause() instanceof LDAPException cause ? cause
                    : new LDAPException(ResultCode.LOCAL_ERROR, "ping failed", e.getCause());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LDAPException(ResultCode.LOCAL_ERROR, "interrupted", e);
        }
    }

    /**
     * After an outage of every server, nothing else would bring one back. Nothing was written meanwhile, and
     * the audit that called this compares the state with the other replicas.
     */
    private void readmitLastInUse() {
        try {
            // an empty server was recreated in the meantime: only the other replicas have the state
            if (!lastInUse.dump(base).isEmpty()) {
                stale.remove(lastInUse);
                LOG.info("{} is back after an outage of every server", lastInUse.name());
            }
        } catch (LDAPException e) {
            LOG.debug("{} is still out: {}", lastInUse.name(), e.getResultCode());
        }
    }

    /** Installs a state obtained elsewhere in every server that can be reached. */
    public void replaceAll(List<Entry> content) {
        for (LdapBackend server : servers) {
            try {
                align(server, content);
                stale.remove(server);
            } catch (LDAPException e) {
                setAside(server, e);
            }
        }
    }

    /** Falls back to rewriting everything when a server refuses to change an entry in place. */
    private int align(LdapBackend server, List<Entry> content) throws LDAPException {
        try {
            return server.reconcile(base, content);
        } catch (LDAPException e) {
            if (!e.getResultCode().isConnectionUsable()) {
                throw e;
            }
            LOG.warn("{}: rebuilding the tree ({})", server.name(), e.getMessage());
            server.reconcile(base, List.of());
            return server.reconcile(base, content);
        }
    }

    public List<LdapBackend> servers() {
        return servers;
    }

    public boolean isHealthy(LdapBackend server) {
        return !stale.contains(server);
    }

    @Override
    public void close() {
        servers.forEach(LdapBackend::close);
    }
}
