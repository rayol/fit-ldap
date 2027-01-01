package br.edu.ufam.fitldap.replica;

import com.unboundid.ldap.listener.InMemoryDirectoryServer;
import com.unboundid.ldap.listener.InMemoryDirectoryServerConfig;
import com.unboundid.ldap.listener.InMemoryListenerConfig;
import com.unboundid.ldap.sdk.Entry;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DirectoryStoreTest {

    private static final String BASE = "dc=fit,dc=example";

    private static InMemoryDirectoryServer server(int port) throws Exception {
        InMemoryDirectoryServerConfig config = new InMemoryDirectoryServerConfig("o=fit");
        config.setSchema(null);
        config.addAdditionalBindCredentials("cn=replica0,o=fit", "secret");
        config.setListenerConfigs(InMemoryListenerConfig.createLDAPConfig("ldap", InetAddress.getLoopbackAddress(),
                port, null));
        InMemoryDirectoryServer server = new InMemoryDirectoryServer(config);
        server.add("dn: o=fit", "objectClass: organization", "o: fit");
        server.add("dn: ou=r0,o=fit", "objectClass: organizationalUnit", "ou: r0");
        server.startListening();
        return server;
    }

    private static LdapBackend backend(int port) throws Exception {
        return new LdapBackend("test=127.0.0.1:" + port, "ou=r0,o=fit", "cn=replica0,o=fit", "secret");
    }

    /** The audit runs in the total order: all replicas wait for it, so a standby that vanished must not hold it. */
    @Test
    @Timeout(60)
    void silentStandbyDoesNotHoldTheAudit() throws Exception {
        InMemoryDirectoryServer own = server(0);
        // accepts connections and never answers, as if the node of the standby had vanished
        ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        int port = silent.getLocalPort();
        LdapBackend standby = backend(port);
        InMemoryDirectoryServer back = null;
        try (DirectoryStore store = new DirectoryStore(List.of(backend(own.getListenPort()), standby), BASE)) {
            store.replaceAll(List.of(new Entry("dn: " + BASE, "objectClass: domain", "dc: fit")));
            assertFalse(store.isHealthy(standby));

            long start = System.nanoTime();
            store.repair();
            store.repair();
            long millis = (System.nanoTime() - start) / 1_000_000;
            assertTrue(millis < 3_000, "two audits took " + millis + " ms");
            assertEquals(1, store.dump().size());

            silent.close();
            back = server(port);
            for (int i = 0; i < 20 && !store.isHealthy(standby); i++) {
                Thread.sleep(500);
                store.repair();
            }
            assertTrue(store.isHealthy(standby));
            assertEquals(1, standby.dump(BASE).size());
        } finally {
            silent.close();
            own.shutDown(true);
            if (back != null) {
                back.shutDown(true);
            }
        }
    }
}
