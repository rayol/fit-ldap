package br.edu.ufam.fitldap.replica;

import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPConnectionOptions;
import com.unboundid.ldap.sdk.LDAPConnectionPool;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.LDAPSearchException;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.OperationType;
import com.unboundid.ldap.sdk.RDN;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchRequest;
import com.unboundid.ldap.sdk.SearchResultEntry;
import com.unboundid.ldap.sdk.SearchScope;
import com.unboundid.ldap.sdk.SimpleBindRequest;
import com.unboundid.ldap.sdk.SingleServerSet;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * One LDAP server of any vendor. Each replica owns a private branch (e.g. ou=r0,o=fit) and stores the
 * logical tree below it: "dc=x" becomes "dc=x,ou=r0,o=fit". Two replicas can therefore share a server
 * (the alternative paths of the architecture) without touching each other's copy.
 */
public final class LdapBackend implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(LdapBackend.class);
    private static final int TIMEOUT_MILLIS = 5_000;
    /** Reconciling and dumping read the whole branch at once. */
    private static final int BULK_TIMEOUT_MILLIS = 120_000;
    /**
     * The pool uses its connections in turn. With a single one, 389 Directory Server sometimes takes 250 ms to
     * notice a request sent right after a reply: its replica fell behind, and the next fault stopped the service.
     */
    private static final int CONNECTIONS = 4;

    static final Comparator<Entry> PARENTS_FIRST =
            Comparator.comparingInt((Entry e) -> depth(e.getDN())).thenComparing(Entry::getDN);

    private final String vendor;
    private final String host;
    private final int port;
    private final String branch;
    private final SimpleBindRequest credentials;
    private LDAPConnectionPool operations;
    private LDAPConnectionPool authentications;

    /** @param address vendor=host:port */
    public LdapBackend(String address, String branch, String bindDn, String password) throws LDAPException {
        int equals = address.indexOf('=');
        int colon = address.lastIndexOf(':');
        this.vendor = address.substring(0, Math.max(equals, 0));
        this.host = address.substring(equals + 1, colon);
        this.port = Integer.parseInt(address.substring(colon + 1));
        this.branch = Canonical.dn(branch);
        this.credentials = new SimpleBindRequest(bindDn, password);
    }

    public String name() {
        return vendor.isEmpty() ? host : vendor + "@" + host;
    }

    public String vendor() {
        return vendor;
    }

    private synchronized LDAPConnectionPool operations() throws LDAPException {
        if (operations == null) {
            operations = new LDAPConnectionPool(serverSet(), credentials, CONNECTIONS, 2 * CONNECTIONS);
            // a write that failed half way must not be repeated blindly; the store repairs it instead
            operations.setRetryFailedOperationsDueToInvalidConnections(
                    EnumSet.of(OperationType.SEARCH, OperationType.BIND));
        }
        return operations;
    }

    private synchronized LDAPConnectionPool authentications() throws LDAPException {
        if (authentications == null) {
            authentications = new LDAPConnectionPool(serverSet(), null, CONNECTIONS, 2 * CONNECTIONS);
            authentications.setRetryFailedOperationsDueToInvalidConnections(true);
        }
        return authentications;
    }

    private SingleServerSet serverSet() {
        LDAPConnectionOptions options = new LDAPConnectionOptions();
        options.setConnectTimeoutMillis(TIMEOUT_MILLIS);
        options.setResponseTimeoutMillis(TIMEOUT_MILLIS);
        options.setFollowReferrals(false);
        return new SingleServerSet(host, port, options);
    }

    private String physical(String dn) {
        return dn + "," + branch;
    }

    private Entry logical(SearchResultEntry entry) throws LDAPException {
        String dn = Canonical.dn(entry.getDN());
        if (!dn.endsWith("," + branch)) {
            throw new LDAPException(ResultCode.OTHER, "Entry outside branch " + branch + ": " + dn);
        }
        return Canonical.entry(dn.substring(0, dn.length() - branch.length() - 1), entry.getAttributes());
    }

    public void ping() throws LDAPException {
        try (LDAPConnection connection = serverSet().getConnection()) {
            connection.bind(credentials);
        }
    }

    /** @return the entry, or null if it does not exist */
    public Entry get(String dn) throws LDAPException {
        List<Entry> found = search(dn, SearchScope.BASE, Filter.createPresenceFilter("objectClass"), TIMEOUT_MILLIS);
        return found == null || found.isEmpty() ? null : found.getFirst();
    }

    /** @return the matching entries, or null if the base does not exist */
    public List<Entry> search(String base, SearchScope scope, Filter filter) throws LDAPException {
        return search(base, scope, filter, TIMEOUT_MILLIS);
    }

    /** The whole tree, parents before children; empty if the base does not exist yet. */
    public List<Entry> dump(String base) throws LDAPException {
        List<Entry> all = search(base, SearchScope.SUB, Filter.createPresenceFilter("objectClass"),
                BULK_TIMEOUT_MILLIS);
        if (all == null) {
            return new ArrayList<>();
        }
        all.sort(PARENTS_FIRST);
        return all;
    }

    private List<Entry> search(String base, SearchScope scope, Filter filter, int timeout) throws LDAPException {
        SearchRequest request = new SearchRequest(physical(base), scope, filter, "*");
        request.setResponseTimeoutMillis(timeout);
        List<SearchResultEntry> found;
        try {
            found = operations().search(request).getSearchEntries();
        } catch (LDAPSearchException e) {
            if (e.getResultCode().equals(ResultCode.NO_SUCH_OBJECT)) {
                return null;
            }
            throw e;
        }
        List<Entry> result = new ArrayList<>(found.size());
        for (SearchResultEntry entry : found) {
            result.add(logical(entry));
        }
        return result;
    }

    public boolean verifyPassword(String dn, String password) throws LDAPException {
        try {
            SimpleBindRequest request = new SimpleBindRequest(physical(dn), password);
            request.setResponseTimeoutMillis(TIMEOUT_MILLIS);
            return authentications().bind(request).getResultCode().equals(ResultCode.SUCCESS);
        } catch (LDAPException e) {
            if (e.getResultCode().isConnectionUsable()) {
                return false;
            }
            throw e;
        }
    }

    public void add(Entry entry) throws LDAPException {
        operations().add(physical(entry.getDN()), entry.getAttributes());
    }

    public void delete(String dn) throws LDAPException {
        operations().delete(physical(dn));
    }

    public void rename(String dn, RDN newRdn, boolean deleteOldRdn, String newSuperior) throws LDAPException {
        operations().modifyDN(physical(dn), newRdn.toString(), deleteOldRdn,
                newSuperior == null ? null : physical(newSuperior));
    }

    /** Takes the entry from one canonical value to another; both have the same DN. */
    public void update(Entry current, Entry desired) throws LDAPException {
        List<Modification> changes = new ArrayList<>();
        for (Attribute attribute : desired.getAttributes()) {
            Attribute old = current.getAttribute(attribute.getName());
            if (old == null || !sameValues(old, attribute)) {
                changes.add(new Modification(ModificationType.REPLACE, attribute.getName(), attribute.getRawValues()));
            }
        }
        for (Attribute attribute : current.getAttributes()) {
            if (!desired.hasAttribute(attribute.getName())) {
                changes.add(new Modification(ModificationType.REPLACE, attribute.getName()));
            }
        }
        if (!changes.isEmpty()) {
            operations().modify(physical(desired.getDN()), changes);
        }
    }

    private static boolean sameValues(Attribute a, Attribute b) {
        return java.util.Arrays.deepEquals(a.getValueByteArrays(), b.getValueByteArrays());
    }

    /**
     * Makes this server hold exactly the given entries (sorted parents first), changing only what
     * differs. Used to seed a new server and to recover one that crashed, was reinstalled or tampered with.
     *
     * @return the number of entries fixed
     */
    public int reconcile(String base, Collection<Entry> desired) throws LDAPException {
        createAncestors(base);
        Map<String, Entry> wanted = new TreeMap<>();
        desired.forEach(entry -> wanted.put(entry.getDN(), entry));
        Map<String, Entry> present = new TreeMap<>();
        List<Entry> current = dump(base);
        int changes = 0;
        for (Entry entry : current.reversed()) {
            if (wanted.containsKey(entry.getDN())) {
                present.put(entry.getDN(), entry);
            } else {
                delete(entry.getDN());
                changes++;
            }
        }
        for (Entry entry : desired) {
            Entry old = present.get(entry.getDN());
            if (old == null) {
                add(entry);
                changes++;
            } else if (!Snapshot.equal(old, entry)) {
                update(old, entry);
                changes++;
            }
        }
        if (changes > 0) {
            LOG.info("{}: {} entries corrected", name(), changes);
        }
        return changes;
    }

    /** Placeholders between the private branch and the logical base, e.g. dc=org,ou=r0,o=fit. */
    private void createAncestors(String base) throws LDAPException {
        List<String> missing = new ArrayList<>();
        for (DN dn = new DN(base).getParent(); dn != null && !dn.isNullDN(); dn = dn.getParent()) {
            missing.addFirst(dn.toString());
        }
        for (String dn : missing) {
            if (get(dn) != null) {
                continue;
            }
            RDN rdn = new DN(dn).getRDN();
            String type = rdn.getAttributeNames()[0];
            String objectClass = switch (type) {
                case "dc" -> "domain";
                case "o" -> "organization";
                case "ou" -> "organizationalUnit";
                case "c" -> "country";
                default -> throw new LDAPException(ResultCode.PARAM_ERROR, "Unsupported base: " + base);
            };
            operations().add(physical(dn), new Attribute("objectClass", "top", objectClass),
                    new Attribute(type, rdn.getAttributeValues()[0]));
        }
    }

    static int depth(String dn) {
        try {
            return new DN(dn).getRDNs().length;
        } catch (LDAPException e) {
            throw new IllegalArgumentException(e);
        }
    }

    @Override
    public synchronized void close() {
        if (operations != null) {
            operations.close();
        }
        if (authentications != null) {
            authentications.close();
        }
    }
}
