package br.edu.ufam.fitldap.replica;

import br.edu.ufam.fitldap.bft.Envelope;
import br.edu.ufam.fitldap.bft.Identities;
import br.edu.ufam.fitldap.bft.Messages;
import br.edu.ufam.fitldap.replica.DirectoryStore.UnavailableException;
import br.edu.ufam.fitldap.replica.Snapshot.Session;
import com.unboundid.asn1.ASN1OctetString;
import com.unboundid.ldap.listener.SearchEntryParer;
import com.unboundid.ldap.protocol.AddRequestProtocolOp;
import com.unboundid.ldap.protocol.AddResponseProtocolOp;
import com.unboundid.ldap.protocol.BindRequestProtocolOp;
import com.unboundid.ldap.protocol.BindResponseProtocolOp;
import com.unboundid.ldap.protocol.CompareRequestProtocolOp;
import com.unboundid.ldap.protocol.CompareResponseProtocolOp;
import com.unboundid.ldap.protocol.DeleteResponseProtocolOp;
import com.unboundid.ldap.protocol.ExtendedRequestProtocolOp;
import com.unboundid.ldap.protocol.ExtendedResponseProtocolOp;
import com.unboundid.ldap.protocol.LDAPMessage;
import com.unboundid.ldap.protocol.ModifyDNRequestProtocolOp;
import com.unboundid.ldap.protocol.ModifyDNResponseProtocolOp;
import com.unboundid.ldap.protocol.ModifyResponseProtocolOp;
import com.unboundid.ldap.protocol.ProtocolOp;
import com.unboundid.ldap.protocol.SearchRequestProtocolOp;
import com.unboundid.ldap.protocol.SearchResultDoneProtocolOp;
import com.unboundid.ldap.protocol.SearchResultEntryProtocolOp;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Control;
import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.ExtendedRequest;
import com.unboundid.ldap.sdk.Filter;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.Modification;
import com.unboundid.ldap.sdk.ModificationType;
import com.unboundid.ldap.sdk.RDN;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.ldap.sdk.SearchScope;
import com.unboundid.ldap.sdk.extensions.PasswordModifyExtendedRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentSkipListMap;

/**
 * Deterministic execution of LDAP requests over heterogeneous servers. Given the same sequence of
 * requests, every correct replica produces the same replies and the same state.
 *
 * Everything that could depend on the vendor (schema strictness, error codes and messages, size
 * limits, ordering, password storage, access control) is decided here; servers only store and look up.
 */
public final class DirectoryStateMachine {

    private static final Logger LOG = LoggerFactory.getLogger(DirectoryStateMachine.class);

    private static final int MAX_RESULTS = 100_000;
    private static final int MAX_SESSIONS = 100_000;
    private static final long SESSION_IDLE_MILLIS = 24 * 3_600_000L;
    private static final byte[] NO_REPLY = {};
    private static final String WHO_AM_I = "1.3.6.1.4.1.4203.1.11.3";
    private static final String START_TLS = "1.3.6.1.4.1.1466.20037";
    private static final String MANAGE_DSA_IT = "2.16.840.1.113730.3.4.2";
    private static final String SCHEMA_DN = "cn=schema";

    /** Values agreed by consensus, the only source of time and uniqueness allowed here. */
    public record Order(int sender, long timestamp, int consensusId) {
    }

    /** A result that is not success. Carries no server text, which would differ between vendors. */
    private static final class Refusal extends Exception {
        final ResultCode code;

        Refusal(ResultCode code, String message) {
            super(message, null, false, false);
            this.code = code;
        }
    }

    private final DirectoryStore store;
    private final String base;
    private final AccessPolicy policy;
    private final ConcurrentSkipListMap<String, Session> sessions = new ConcurrentSkipListMap<>();
    private final ConcurrentSkipListMap<Integer, Long> counters = new ConcurrentSkipListMap<>();

    public DirectoryStateMachine(DirectoryStore store, String base, AccessPolicy policy) {
        this.store = store;
        this.base = base;
        this.policy = policy;
    }

    // ---------------------------------------------------------------- state

    public byte[] snapshot() throws UnavailableException {
        return new Snapshot(store.dump(), new TreeMap<>(sessions), new TreeMap<>(counters)).encode();
    }

    public void install(byte[] state) {
        Snapshot snapshot = Snapshot.decode(state);
        store.replaceAll(snapshot.entries());
        sessions.clear();
        sessions.putAll(snapshot.sessions());
        counters.clear();
        counters.putAll(snapshot.counters());
    }

    /** @return false for a request already executed, i.e. a replay by a faulty replica */
    public boolean accept(int sender, long counter) {
        Long last = counters.get(sender);
        if (last != null && counter <= last) {
            return false;
        }
        counters.put(sender, counter);
        return true;
    }

    // ---------------------------------------------------------------- requests

    /** @param order null for read-only requests executed without consensus */
    public byte[] execute(Envelope request, int sender, Order order) {
        String key = Identities.principal(sender) + ":" + Long.toHexString(request.connectionId());
        if (request.kind() == Envelope.Kind.CLOSE) {
            sessions.remove(key);
            return NO_REPLY;
        }
        LDAPMessage message;
        try {
            message = Messages.decode(request.ldap());
        } catch (LDAPException e) {
            return NO_REPLY;
        }
        Session session = sessions.get(key);
        byte type = message.getProtocolOpType();
        boolean write = isWrite(type);
        if (order == null && (write || type == LDAPMessage.PROTOCOL_OP_TYPE_BIND_REQUEST)) {
            return NO_REPLY; // changes state without consensus: only a faulty gateway would ask for it
        }
        if (write && session != null && session.lastRequest() == request.requestId()) {
            return session.lastReply();
        }

        List<ProtocolOp> replies = new ArrayList<>();
        try {
            if (session == null && request.bound() && type != LDAPMessage.PROTOCOL_OP_TYPE_BIND_REQUEST) {
                throw new Refusal(ResultCode.UNAVAILABLE, "session expired, authenticate again");
            }
            rejectCriticalControls(message.getControls());
            dispatch(message, key, session == null ? "" : session.dn(), order, replies);
        } catch (Refusal e) {
            replies.add(result(type, message, e.code, e.getMessage()));
        } catch (UnavailableException e) {
            replies.add(result(type, message, ResultCode.UNAVAILABLE, e.getMessage()));
        } catch (LDAPException e) {
            replies.add(result(type, message, e.getResultCode(), null)); // malformed DN, filter...
        }
        byte[] reply = Messages.encode(message.getMessageID(), replies);
        if (write) {
            // absent if the operation itself ended the session, e.g. by deleting the user
            sessions.computeIfPresent(key, (k, s) ->
                    new Session(s.dn(), order.timestamp(), request.requestId(), reply));
        }
        return reply;
    }

    private static boolean isWrite(byte type) {
        return switch (type) {
            case LDAPMessage.PROTOCOL_OP_TYPE_ADD_REQUEST, LDAPMessage.PROTOCOL_OP_TYPE_DELETE_REQUEST,
                 LDAPMessage.PROTOCOL_OP_TYPE_MODIFY_REQUEST, LDAPMessage.PROTOCOL_OP_TYPE_MODIFY_DN_REQUEST,
                 LDAPMessage.PROTOCOL_OP_TYPE_EXTENDED_REQUEST -> true;
            default -> false;
        };
    }

    private void dispatch(LDAPMessage message, String key, String user, Order order, List<ProtocolOp> replies)
            throws Refusal, UnavailableException, LDAPException {
        byte type = message.getProtocolOpType();
        switch (type) {
            case LDAPMessage.PROTOCOL_OP_TYPE_BIND_REQUEST -> bind(message.getBindRequestProtocolOp(), key, order);
            case LDAPMessage.PROTOCOL_OP_TYPE_SEARCH_REQUEST -> {
                search(message.getSearchRequestProtocolOp(), user, replies);
                return;
            }
            case LDAPMessage.PROTOCOL_OP_TYPE_COMPARE_REQUEST -> {
                boolean equal = compare(message.getCompareRequestProtocolOp(), user);
                replies.add(new CompareResponseProtocolOp(equal ? ResultCode.COMPARE_TRUE_INT_VALUE
                        : ResultCode.COMPARE_FALSE_INT_VALUE, null, null, null));
                return;
            }
            case LDAPMessage.PROTOCOL_OP_TYPE_ADD_REQUEST -> add(message.getAddRequestProtocolOp(), user, order);
            case LDAPMessage.PROTOCOL_OP_TYPE_DELETE_REQUEST ->
                    delete(Canonical.dn(message.getDeleteRequestProtocolOp().getDN()), user);
            case LDAPMessage.PROTOCOL_OP_TYPE_MODIFY_REQUEST -> {
                var modify = message.getModifyRequestProtocolOp();
                modify(Canonical.dn(modify.getDN()), modify.getModifications(), user, key, order);
            }
            case LDAPMessage.PROTOCOL_OP_TYPE_MODIFY_DN_REQUEST ->
                    rename(message.getModifyDNRequestProtocolOp(), user);
            case LDAPMessage.PROTOCOL_OP_TYPE_EXTENDED_REQUEST -> {
                replies.add(extended(message.getExtendedRequestProtocolOp(), user, key, order));
                return;
            }
            default -> throw new Refusal(ResultCode.PROTOCOL_ERROR, "unsupported operation");
        }
        replies.add(result(type, message, ResultCode.SUCCESS, null));
    }

    private static void rejectCriticalControls(List<Control> controls) throws Refusal {
        for (Control control : controls) {
            if (control.isCritical() && !control.getOID().equals(MANAGE_DSA_IT)) {
                throw new Refusal(ResultCode.UNAVAILABLE_CRITICAL_EXTENSION,
                        "unsupported control: " + control.getOID());
            }
        }
    }

    private static ProtocolOp result(byte requestType, LDAPMessage message, ResultCode code, String text) {
        int value = code.intValue();
        return switch (requestType) {
            case LDAPMessage.PROTOCOL_OP_TYPE_BIND_REQUEST ->
                    new BindResponseProtocolOp(value, null, text, null, null);
            case LDAPMessage.PROTOCOL_OP_TYPE_SEARCH_REQUEST -> new SearchResultDoneProtocolOp(value, null, text, null);
            case LDAPMessage.PROTOCOL_OP_TYPE_COMPARE_REQUEST -> new CompareResponseProtocolOp(value, null, text, null);
            case LDAPMessage.PROTOCOL_OP_TYPE_ADD_REQUEST -> new AddResponseProtocolOp(value, null, text, null);
            case LDAPMessage.PROTOCOL_OP_TYPE_DELETE_REQUEST -> new DeleteResponseProtocolOp(value, null, text, null);
            case LDAPMessage.PROTOCOL_OP_TYPE_MODIFY_REQUEST -> new ModifyResponseProtocolOp(value, null, text, null);
            case LDAPMessage.PROTOCOL_OP_TYPE_MODIFY_DN_REQUEST ->
                    new ModifyDNResponseProtocolOp(value, null, text, null);
            default -> new ExtendedResponseProtocolOp(value, null, text, null, null, null);
        };
    }

    // ---------------------------------------------------------------- authentication

    private void bind(BindRequestProtocolOp request, String key, Order order)
            throws Refusal, UnavailableException, LDAPException {
        sessions.remove(key); // RFC 4511: a failed bind leaves the connection anonymous
        if (request.getCredentialsType() != BindRequestProtocolOp.CRED_TYPE_SIMPLE) {
            throw new Refusal(ResultCode.AUTH_METHOD_NOT_SUPPORTED, "only simple authentication is supported");
        }
        String password = request.getSimplePassword().stringValue();
        if (request.getBindDN().isEmpty() && password.isEmpty()) {
            return;
        }
        if (password.isEmpty()) {
            throw new Refusal(ResultCode.UNWILLING_TO_PERFORM, "empty password");
        }
        String dn = Canonical.dn(request.getBindDN());
        if (!isInTree(dn) || store.get(dn) == null || !store.verifyPassword(dn, password)) {
            throw new Refusal(ResultCode.INVALID_CREDENTIALS, null);
        }
        purgeSessions(order.timestamp());
        sessions.put(key, new Session(dn, order.timestamp(), -1, NO_REPLY));
    }

    private void purgeSessions(long now) {
        if (sessions.size() < MAX_SESSIONS) {
            if (sessions.size() % 100 == 0) { // connections lost along with their gateway
                sessions.values().removeIf(session -> now - session.lastUsed() > SESSION_IDLE_MILLIS);
            }
            return;
        }
        sessions.entrySet().stream()
                .min(Comparator.comparingLong((java.util.Map.Entry<String, Session> e) -> e.getValue().lastUsed())
                        .thenComparing(java.util.Map.Entry::getKey))
                .ifPresent(oldest -> sessions.remove(oldest.getKey()));
    }

    private void dropSessions(String dn, String exceptKey) {
        sessions.entrySet().removeIf(e -> !e.getKey().equals(exceptKey)
                && (e.getValue().dn().equals(dn) || e.getValue().dn().endsWith("," + dn)));
    }

    private void requireAdmin(String user) throws Refusal, UnavailableException {
        if (!isAdmin(user)) {
            throw new Refusal(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, null);
        }
    }

    private boolean isAdmin(String user) throws UnavailableException {
        if (user.isEmpty()) {
            return false;
        }
        Entry group = store.get(policy.adminGroup());
        return group != null && group.hasAttribute("member")
                && List.of(group.getAttributeValues("member")).contains(user);
    }

    private void requireRead(String user) throws Refusal {
        if (user.isEmpty() && !policy.anonymousRead()) {
            throw new Refusal(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, "authentication required");
        }
    }

    // ---------------------------------------------------------------- reads

    private void search(SearchRequestProtocolOp request, String user, List<ProtocolOp> replies)
            throws Refusal, UnavailableException, LDAPException {
        String searchBase = Canonical.dn(request.getBaseDN());
        SearchScope scope = request.getScope();
        List<Entry> found;
        if (scope.equals(SearchScope.BASE) && searchBase.isEmpty()) {
            found = matching(rootDse(), request.getFilter());
        } else if (scope.equals(SearchScope.BASE) && searchBase.equals(SCHEMA_DN)) {
            found = matching(schemaEntry(), request.getFilter());
        } else {
            requireRead(user);
            if (!isInTree(searchBase)) {
                throw new Refusal(ResultCode.NO_SUCH_OBJECT, null);
            }
            Filter filter = portable(request.getFilter());
            found = store.search(searchBase, scope, candidates(filter));
            if (found == null) {
                throw new Refusal(ResultCode.NO_SUCH_OBJECT, null);
            }
            List<Entry> matches = new ArrayList<>();
            for (Entry entry : found) {
                matches.addAll(matching(entry, filter));
            }
            found = matches;
            found.sort(LdapBackend.PARENTS_FIRST);
        }
        int limit = request.getSizeLimit() > 0 ? Math.min(request.getSizeLimit(), MAX_RESULTS) : MAX_RESULTS;
        SearchEntryParer parer = new SearchEntryParer(request.getAttributes(), Canonical.schema());
        for (Entry entry : found.subList(0, Math.min(limit, found.size()))) {
            Entry visible = entry.duplicate();
            visible.removeAttribute(Canonical.PASSWORD);
            Entry pared = parer.pareEntry(visible);
            List<Attribute> attributes = new ArrayList<>();
            for (Attribute attribute : pared.getAttributes()) {
                attributes.add(request.typesOnly() ? new Attribute(attribute.getName()) : attribute);
            }
            replies.add(new SearchResultEntryProtocolOp(entry.getDN(), attributes));
        }
        boolean exceeded = found.size() > limit;
        replies.add(new SearchResultDoneProtocolOp(
                (exceeded ? ResultCode.SIZE_LIMIT_EXCEEDED : ResultCode.SUCCESS).intValue(), null, null, null));
    }

    private static List<Entry> matching(Entry entry, Filter filter) throws LDAPException {
        return filter.matchesEntry(entry, Canonical.schema()) ? List.of(entry) : List.of();
    }

    /** Keeps only filters that every server evaluates alike, and that do not probe passwords. */
    private static Filter portable(Filter filter) throws Refusal {
        switch (filter.getFilterType()) {
            case Filter.FILTER_TYPE_AND, Filter.FILTER_TYPE_OR -> {
                List<Filter> parts = new ArrayList<>();
                for (Filter part : filter.getComponents()) {
                    parts.add(portable(part));
                }
                return filter.getFilterType() == Filter.FILTER_TYPE_AND
                        ? Filter.createANDFilter(parts) : Filter.createORFilter(parts);
            }
            case Filter.FILTER_TYPE_NOT -> {
                return Filter.createNOTFilter(portable(filter.getNOTComponent()));
            }
            case Filter.FILTER_TYPE_EXTENSIBLE_MATCH ->
                    throw new Refusal(ResultCode.INAPPROPRIATE_MATCHING, "unsupported extended filter");
            default -> {
                String name = Canonical.attributeName(filter.getAttributeName());
                if (name.equals(Canonical.PASSWORD)) {
                    throw new Refusal(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, null);
                }
                if (Canonical.schema().getAttributeType(name) == null
                        || Canonical.schema().getAttributeType(name).isOperational()) {
                    // undefined in some servers, defined in others: never matches (RFC 4511, 4.5.1.7)
                    return Filter.createNOTFilter(Filter.createPresenceFilter("objectClass"));
                }
                return switch (filter.getFilterType()) {
                    case Filter.FILTER_TYPE_EQUALITY, Filter.FILTER_TYPE_APPROXIMATE_MATCH ->
                            Filter.createEqualityFilter(name, Canonical.text(name, filter.getAssertionValueBytes(), true));
                    case Filter.FILTER_TYPE_SUBSTRING -> Filter.createSubstringFilter(name,
                            fragment(name, filter.getSubInitialBytes()),
                            Arrays.stream(filter.getSubAnyBytes()).map(part -> fragment(name, part)).toArray(byte[][]::new),
                            fragment(name, filter.getSubFinalBytes()));
                    default -> filter;
                };
            }
        }
    }

    /**
     * A filter for the LDAP server that matches at least the same entries. Servers disagree on ordering
     * (389DS compares uidNumber as text), so the replica itself decides the inequalities.
     */
    private static Filter candidates(Filter filter) {
        return switch (filter.getFilterType()) {
            case Filter.FILTER_TYPE_AND -> Filter.createANDFilter(
                    Arrays.stream(filter.getComponents()).map(DirectoryStateMachine::candidates).toList());
            case Filter.FILTER_TYPE_OR -> Filter.createORFilter(
                    Arrays.stream(filter.getComponents()).map(DirectoryStateMachine::candidates).toList());
            case Filter.FILTER_TYPE_NOT -> candidates(filter.getNOTComponent()).equals(filter.getNOTComponent())
                    ? filter : Filter.createPresenceFilter("objectClass");
            case Filter.FILTER_TYPE_GREATER_OR_EQUAL, Filter.FILTER_TYPE_LESS_OR_EQUAL ->
                    Filter.createPresenceFilter(filter.getAttributeName());
            default -> filter;
        };
    }

    private static byte[] fragment(String name, byte[] value) {
        return value == null ? null : Canonical.text(name, value, false);
    }

    private boolean compare(CompareRequestProtocolOp request, String user)
            throws Refusal, UnavailableException, LDAPException {
        requireRead(user);
        String name = Canonical.attributeName(request.getAttributeName());
        if (name.equals(Canonical.PASSWORD)) {
            throw new Refusal(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, null);
        }
        Entry entry = existing(Canonical.dn(request.getDN()));
        Attribute attribute = entry.getAttribute(name);
        if (attribute == null) {
            throw new Refusal(ResultCode.NO_SUCH_ATTRIBUTE, null);
        }
        return attribute.hasValue(request.getAssertionValue().getValue());
    }

    private Entry rootDse() throws LDAPException {
        return new Entry("", Canonical.schema(),
                new Attribute("objectClass", "top"),
                new Attribute("namingContexts", base),
                new Attribute("subschemaSubentry", SCHEMA_DN),
                new Attribute("supportedLDAPVersion", "3"),
                new Attribute("supportedControl", MANAGE_DSA_IT),
                new Attribute("supportedExtension", START_TLS,
                        PasswordModifyExtendedRequest.PASSWORD_MODIFY_REQUEST_OID, WHO_AM_I),
                new Attribute("vendorName", "FIT-LDAP"));
    }

    private static Entry schemaEntry() {
        Entry entry = Canonical.schema().getSchemaEntry().duplicate();
        entry.setDN(SCHEMA_DN);
        return entry;
    }

    // ---------------------------------------------------------------- writes

    private void add(AddRequestProtocolOp request, String user, Order order)
            throws Refusal, UnavailableException, LDAPException {
        requireAdmin(user);
        String dn = Canonical.dn(request.getDN());
        requireBelowBase(dn);
        rejectUnwritable(request.getAttributes().stream().map(Attribute::getName).toList());
        String parent = new DN(dn).getParentString();
        if (store.get(dn) != null) {
            throw new Refusal(ResultCode.ENTRY_ALREADY_EXISTS, null);
        }
        existing(parent);

        List<Attribute> attributes = new ArrayList<>(request.getAttributes());
        RDN rdn = new DN(request.getDN(), Canonical.schema()).getRDN();
        for (int i = 0; i < rdn.getAttributeNames().length; i++) {
            String name = Canonical.attributeName(rdn.getAttributeNames()[i]);
            byte[] value = rdn.getByteArrayAttributeValues()[i];
            Entry given = Canonical.entry(dn, attributes);
            if (!given.hasAttribute(name) || !given.getAttribute(name).hasValue(value)) {
                attributes.add(new Attribute(name, value));
            }
        }
        store.add(validated(hashPasswords(Canonical.entry(dn, attributes), null, order)));
    }

    private void delete(String dn, String user) throws Refusal, UnavailableException {
        requireAdmin(user);
        requireBelowBase(dn);
        existing(dn);
        if (store.hasChildren(dn)) {
            throw new Refusal(ResultCode.NOT_ALLOWED_ON_NONLEAF, null);
        }
        store.delete(dn);
        dropSessions(dn, null);
    }

    private void modify(String dn, List<Modification> modifications, String user, String key, Order order)
            throws Refusal, UnavailableException, LDAPException {
        List<String> names = modifications.stream().map(m -> Canonical.attributeName(m.getAttributeName())).toList();
        if (!(dn.equals(user) && policy.selfWritable().containsAll(names))) {
            requireAdmin(user);
        }
        rejectUnwritable(names);
        Entry current = existing(dn);
        List<Modification> effective = new ArrayList<>();
        for (Modification modification : modifications) {
            effective.add(resolvePasswords(modification, current));
        }
        Entry changed;
        try {
            changed = Entry.applyModifications(current, false, effective);
        } catch (LDAPException e) {
            throw new Refusal(e.getResultCode(), e.getMessage());
        }
        store.update(current, validated(hashPasswords(Canonical.entry(dn, changed.getAttributes()), current, order)));
        if (names.contains(Canonical.PASSWORD)) {
            dropSessions(dn, key);
        }
    }

    /** "delete: userPassword" with the old password in clear refers to the hash that matches it. */
    private static Modification resolvePasswords(Modification modification, Entry entry) throws Refusal {
        if (!Canonical.attributeName(modification.getAttributeName()).equals(Canonical.PASSWORD)
                || !modification.getModificationType().equals(ModificationType.DELETE) || !modification.hasValue()) {
            return modification;
        }
        List<String> stored = new ArrayList<>();
        for (byte[] password : modification.getValueByteArrays()) {
            String match = null;
            for (String hash : passwords(entry)) {
                if (PasswordHash.verify(password, hash)) {
                    match = hash;
                }
            }
            if (match == null) {
                throw new Refusal(ResultCode.NO_SUCH_ATTRIBUTE, "incorrect current password");
            }
            stored.add(match);
        }
        return new Modification(ModificationType.DELETE, Canonical.PASSWORD, stored.toArray(new String[0]));
    }

    private static List<String> passwords(Entry entry) {
        String[] values = entry == null ? null : entry.getAttributeValues(Canonical.PASSWORD);
        return values == null ? List.of() : List.of(values);
    }

    /** Hashes new passwords; those already stored are kept as they are. */
    private static Entry hashPasswords(Entry entry, Entry previous, Order order) throws LDAPException {
        if (!entry.hasAttribute(Canonical.PASSWORD)) {
            return entry;
        }
        List<String> known = passwords(previous);
        List<String> hashes = new ArrayList<>();
        for (byte[] value : entry.getAttributeValueByteArrays(Canonical.PASSWORD)) {
            String text = new String(value, StandardCharsets.UTF_8);
            byte[] salt = PasswordHash.salt(order.timestamp() + "|" + order.consensusId() + "|" + order.sender()
                    + "|" + entry.getDN() + "|" + hashes.size());
            hashes.add(known.contains(text) ? text : PasswordHash.hash(value, salt));
        }
        Entry result = entry.duplicate();
        result.setAttribute(Canonical.PASSWORD, hashes);
        return Canonical.entry(entry.getDN(), result.getAttributes());
    }

    private void rename(ModifyDNRequestProtocolOp request, String user)
            throws Refusal, UnavailableException, LDAPException {
        requireAdmin(user);
        String dn = Canonical.dn(request.getDN());
        requireBelowBase(dn);
        if (dn.equals(base)) {
            throw new Refusal(ResultCode.UNWILLING_TO_PERFORM, null);
        }
        Entry current = existing(dn);
        String oldParent = new DN(dn).getParentString();
        String parent = request.getNewSuperiorDN() == null ? oldParent : Canonical.dn(request.getNewSuperiorDN());
        requireBelowBase(parent);
        existing(parent);
        if (parent.equals(dn) || parent.endsWith("," + dn)) {
            throw new Refusal(ResultCode.UNWILLING_TO_PERFORM, null);
        }
        String target = Canonical.dn(request.getNewRDN() + "," + parent);
        if (!target.equals(dn) && store.get(target) != null) {
            throw new Refusal(ResultCode.ENTRY_ALREADY_EXISTS, null);
        }
        if (LdapBackend.depth(target) != LdapBackend.depth(parent) + 1) {
            throw new Refusal(ResultCode.INVALID_DN_SYNTAX, null);
        }
        rejectUnwritable(List.of(new RDN(request.getNewRDN()).getAttributeNames()));

        Entry moved = Entry.applyModifyDN(current, request.getNewRDN(), request.deleteOldRDN(), parent);
        Entry desired = validated(Canonical.entry(target, moved.getAttributes()));
        if (!target.equals(dn)) {
            store.rename(dn, new DN(target).getRDN(), request.deleteOldRDN(), parent.equals(oldParent) ? null : parent);
        }
        // servers differ in how they adjust the naming attributes, so the outcome is imposed
        store.update(existing(target), desired);
        dropSessions(dn, null);
    }

    private ProtocolOp extended(ExtendedRequestProtocolOp request, String user, String key, Order order)
            throws Refusal, UnavailableException, LDAPException {
        if (request.getOID().equals(WHO_AM_I)) {
            return new ExtendedResponseProtocolOp(ResultCode.SUCCESS_INT_VALUE, null, null, null, null,
                    new ASN1OctetString(user.isEmpty() ? "" : "dn:" + user));
        }
        if (!request.getOID().equals(PasswordModifyExtendedRequest.PASSWORD_MODIFY_REQUEST_OID)) {
            throw new Refusal(ResultCode.PROTOCOL_ERROR, "unsupported extended operation");
        }
        if (user.isEmpty()) {
            throw new Refusal(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, null);
        }
        var change = new PasswordModifyExtendedRequest(new ExtendedRequest(request.getOID(), request.getValue()));
        String identity = change.getUserIdentity();
        String dn = identity == null || identity.isEmpty() ? user
                : Canonical.dn(identity.toLowerCase(Locale.ROOT).startsWith("dn:") ? identity.substring(3) : identity);
        if (change.getNewPassword() == null) {
            throw new Refusal(ResultCode.UNWILLING_TO_PERFORM, "a new password is required");
        }
        if (change.getOldPassword() != null
                && (!isInTree(dn) || !store.verifyPassword(dn, change.getOldPassword()))) {
            throw new Refusal(ResultCode.INVALID_CREDENTIALS, null);
        }
        modify(dn, List.of(new Modification(ModificationType.REPLACE, Canonical.PASSWORD, change.getNewPassword())),
                user, key, order);
        return new ExtendedResponseProtocolOp(ResultCode.SUCCESS_INT_VALUE, null, null, null, null, null);
    }

    // ---------------------------------------------------------------- validation

    private boolean isInTree(String dn) {
        return dn.equals(base) || dn.endsWith("," + base);
    }

    private void requireBelowBase(String dn) throws Refusal {
        if (!isInTree(dn)) {
            throw new Refusal(ResultCode.NO_SUCH_OBJECT, "outside " + base);
        }
    }

    private Entry existing(String dn) throws Refusal, UnavailableException {
        Entry entry = isInTree(dn) ? store.get(dn) : null;
        if (entry == null) {
            throw new Refusal(ResultCode.NO_SUCH_OBJECT, null);
        }
        return entry;
    }

    private static void rejectUnwritable(List<String> names) throws Refusal {
        String reason = Canonical.unwritable(names);
        if (reason != null) {
            throw new Refusal(ResultCode.OBJECT_CLASS_VIOLATION, reason);
        }
    }

    private static Entry validated(Entry entry) throws Refusal {
        String reason = Canonical.violation(entry);
        if (reason != null) {
            LOG.debug("{} refused: {}", entry.getDN(), reason);
            throw new Refusal(ResultCode.OBJECT_CLASS_VIOLATION, reason);
        }
        return entry;
    }

    public int sessionCount() {
        return sessions.size();
    }
}
