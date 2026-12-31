package br.edu.ufam.fitldap.gateway;

import br.edu.ufam.fitldap.Config;
import br.edu.ufam.fitldap.StatusServer;
import br.edu.ufam.fitldap.bft.BftClient;
import br.edu.ufam.fitldap.bft.BftConfig;
import br.edu.ufam.fitldap.bft.Envelope;
import br.edu.ufam.fitldap.bft.Identities;
import br.edu.ufam.fitldap.bft.Messages;
import com.unboundid.ldap.listener.LDAPListener;
import com.unboundid.ldap.listener.LDAPListenerClientConnection;
import com.unboundid.ldap.listener.LDAPListenerConfig;
import com.unboundid.ldap.listener.LDAPListenerRequestHandler;
import com.unboundid.ldap.listener.StartTLSRequestHandler;
import com.unboundid.ldap.protocol.*;
import com.unboundid.ldap.sdk.Control;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ResultCode;
import com.unboundid.util.json.JSONNumber;
import com.unboundid.util.json.JSONObject;
import com.unboundid.util.json.JSONString;
import com.unboundid.util.json.JSONValue;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Looks like an ordinary LDAP server to clients and hides the replication protocol from them: each
 * request is wrapped in a BFT message and sent to all replicas, and the reply that 2f+1 of them agree
 * on goes back to the client.
 */
public final class GatewayServer implements AutoCloseable {

    private static final Logger LOG = LoggerFactory.getLogger(GatewayServer.class);
    private static final int MAX_MESSAGE_BYTES = 1 << 20;

    private final int number;
    private final BftClient replicas;
    private final Firewall firewall;
    private final boolean orderedReads;
    private final boolean requireTls;
    private final SecureRandom random = new SecureRandom();
    private final ExecutorService cleaner = Executors.newSingleThreadExecutor(Thread.ofPlatform().daemon().factory());
    private final AtomicInteger open = new AtomicInteger();
    private final AtomicLong served = new AtomicLong();
    private final AtomicLong failed = new AtomicLong();
    private final AtomicLong refused = new AtomicLong();
    private LDAPListener ldap;
    private LDAPListener ldaps;

    public GatewayServer(int number, BftClient replicas, Config config) {
        this.number = number;
        this.replicas = replicas;
        this.orderedReads = !config.get("READS", "ordered").equals("unordered");
        this.requireTls = config.flag("REQUIRE_TLS", false);
        this.firewall = new Firewall(config.integer("MAX_CONNECTIONS_PER_IP", 500),
                config.integer("MAX_REQUESTS_PER_IP", 5000), config.integer("MAX_BIND_FAILURES", 10));
    }

    public static GatewayServer start(Config config) throws Exception {
        int number = config.integer("GATEWAY_ID", 1);
        Path secrets = Path.of(config.require("SECRETS_DIR"));
        Path home = BftConfig.write(Path.of(config.get("WORK_DIR", "/tmp/fit")).resolve("gateway"),
                config.list("REPLICAS", ""), secrets, "0.0.0.0", 5000);
        BftClient replicas = new BftClient(home, Identities.gateway(number), config.integer("PROXIES", 32),
                config.integer("BFT_TIMEOUT_SECONDS", 10), 3);
        GatewayServer gateway = new GatewayServer(number, replicas, config);
        gateway.listen(config.integer("LDAP_PORT", 389), config.integer("LDAPS_PORT", 636), secrets.resolve("tls.p12"));
        int statusPort = config.integer("STATUS_PORT", 8080);
        if (statusPort > 0) {
            StatusServer.start(statusPort, gateway::status);
        }
        LOG.info("Gateway {} is up", number);
        return gateway;
    }

    private void listen(int ldapPort, int ldapsPort, Path keyStore) throws Exception {
        SSLContext tls = tlsContext(keyStore);
        LDAPListenerConfig plain = new LDAPListenerConfig(ldapPort,
                new StartTLSRequestHandler(tls.getSocketFactory(), new Handler(null)));
        plain.setMaxMessageSizeBytes(MAX_MESSAGE_BYTES);
        ldap = new LDAPListener(plain);
        ldap.startListening();

        LDAPListenerConfig secure = new LDAPListenerConfig(ldapsPort, new Handler(null));
        secure.setMaxMessageSizeBytes(MAX_MESSAGE_BYTES);
        secure.setServerSocketFactory(tls.getServerSocketFactory());
        ldaps = new LDAPListener(secure);
        ldaps.startListening();
    }

    private static SSLContext tlsContext(Path file) throws GeneralSecurityException, IOException {
        char[] password = "fit-ldap".toCharArray();
        KeyStore store = KeyStore.getInstance("PKCS12");
        try (InputStream in = Files.newInputStream(file)) {
            store.load(in, password);
        }
        KeyManagerFactory keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, password);
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        return context;
    }

    public JSONObject status() {
        Map<String, JSONValue> fields = new LinkedHashMap<>();
        fields.put("type", new JSONString("gateway"));
        fields.put("id", new JSONNumber(number));
        fields.put("connections", new JSONNumber(open.get()));
        fields.put("served", new JSONNumber(served.get()));
        fields.put("failed", new JSONNumber(failed.get()));
        fields.put("refused", new JSONNumber(refused.get()));
        return new JSONObject(fields);
    }

    @Override
    public void close() {
        ldap.shutDown(true);
        ldaps.shutDown(true);
        cleaner.shutdownNow();
        replicas.close();
    }

    /** One instance per client connection; the listener calls it from a single thread. */
    private final class Handler extends LDAPListenerRequestHandler {

        private final LDAPListenerClientConnection connection;
        private final String address;
        private final long connectionId = random.nextLong();
        private long requestId;
        private boolean bound;

        Handler(LDAPListenerClientConnection connection) {
            this.connection = connection;
            this.address = connection == null ? "" : connection.getSocket().getInetAddress().getHostAddress();
        }

        @Override
        public LDAPListenerRequestHandler newInstance(LDAPListenerClientConnection client) throws LDAPException {
            Handler handler = new Handler(client);
            if (!firewall.connect(handler.address)) {
                firewall.disconnect(handler.address);
                refused.incrementAndGet();
                throw new LDAPException(ResultCode.BUSY, "too many connections");
            }
            open.incrementAndGet();
            return handler;
        }

        @Override
        public void closeInstance() {
            firewall.disconnect(address);
            open.decrementAndGet();
            if (bound && !cleaner.isShutdown()) {
                cleaner.execute(() -> {
                    try {
                        replicas.invoke(Envelope.Kind.CLOSE, connectionId, Long.MAX_VALUE, false, new byte[0], true);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
            }
        }

        /** @return the final message for the client; preceding ones (search entries) are already sent */
        private LDAPMessage forward(int id, ProtocolOp request, List<Control> controls, boolean ordered) {
            if (!firewall.allowRequest(address)) {
                refused.incrementAndGet();
                return null;
            }
            LDAPMessage message = new LDAPMessage(id, request, controls);
            try {
                byte[] reply = replicas.invoke(Envelope.Kind.LDAP, connectionId, ++requestId, bound,
                        Messages.encode(message), ordered);
                if (reply != null) {
                    List<LDAPMessage> messages = Messages.decodeAll(reply);
                    for (LDAPMessage entry : messages.subList(0, messages.size() - 1)) {
                        connection.sendSearchResultEntry(id, entry.getSearchResultEntryProtocolOp());
                    }
                    served.incrementAndGet();
                    return messages.getLast();
                }
            } catch (LDAPException | ClassCastException e) {
                LOG.warn("Reply not delivered to {}: {}", address, e.getMessage());
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            failed.incrementAndGet();
            return null;
        }

        private static final int UNAVAILABLE = ResultCode.UNAVAILABLE_INT_VALUE;
        private static final String NO_QUORUM = "service unavailable, try again";

        private LDAPMessage orElse(LDAPMessage reply, int id, ProtocolOp failure) {
            return reply != null ? reply : new LDAPMessage(id, failure);
        }

        @Override
        public LDAPMessage processBindRequest(int id, BindRequestProtocolOp request, List<Control> controls) {
            String dn = request.getBindDN();
            boolean anonymous = dn.isEmpty();
            if (requireTls && !anonymous && !(connection.getSocket() instanceof SSLSocket)) {
                return new LDAPMessage(id, new BindResponseProtocolOp(
                        ResultCode.CONFIDENTIALITY_REQUIRED_INT_VALUE, null, "use StartTLS or LDAPS", null, null));
            }
            if (!firewall.allowBind(address, dn)) {
                refused.incrementAndGet();
                return new LDAPMessage(id, new BindResponseProtocolOp(ResultCode.BUSY_INT_VALUE, null,
                        "too many attempts, wait", null, null));
            }
            LDAPMessage reply = forward(id, request, controls, true);
            boolean success = reply != null
                    && reply.getBindResponseProtocolOp().getResultCode() == ResultCode.SUCCESS_INT_VALUE;
            bound = success && !anonymous;
            if (reply != null && !anonymous) {
                firewall.bindResult(address, dn, success);
            }
            return orElse(reply, id, new BindResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null, null));
        }

        @Override
        public LDAPMessage processSearchRequest(int id, SearchRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, orderedReads), id,
                    new SearchResultDoneProtocolOp(UNAVAILABLE, null, NO_QUORUM, null));
        }

        @Override
        public LDAPMessage processCompareRequest(int id, CompareRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, orderedReads), id,
                    new CompareResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null));
        }

        @Override
        public LDAPMessage processAddRequest(int id, AddRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, true), id,
                    new AddResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null));
        }

        @Override
        public LDAPMessage processDeleteRequest(int id, DeleteRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, true), id,
                    new DeleteResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null));
        }

        @Override
        public LDAPMessage processModifyRequest(int id, ModifyRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, true), id,
                    new ModifyResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null));
        }

        @Override
        public LDAPMessage processModifyDNRequest(int id, ModifyDNRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, true), id,
                    new ModifyDNResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null));
        }

        @Override
        public LDAPMessage processExtendedRequest(int id, ExtendedRequestProtocolOp request, List<Control> controls) {
            return orElse(forward(id, request, controls, true), id,
                    new ExtendedResponseProtocolOp(UNAVAILABLE, null, NO_QUORUM, null, null, null));
        }
    }
}
