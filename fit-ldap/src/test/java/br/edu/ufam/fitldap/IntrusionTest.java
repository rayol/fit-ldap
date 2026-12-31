package br.edu.ufam.fitldap;

import br.edu.ufam.fitldap.bft.BftClient;
import br.edu.ufam.fitldap.bft.BftConfig;
import br.edu.ufam.fitldap.bft.Envelope;
import br.edu.ufam.fitldap.bft.Identities;
import br.edu.ufam.fitldap.tools.Provision;
import com.unboundid.ldap.sdk.*;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.function.BooleanSupplier;

import static br.edu.ufam.fitldap.Cluster.ADMIN;
import static br.edu.ufam.fitldap.Cluster.BASE;
import static org.junit.jupiter.api.Assertions.*;

/** Faults and attacks of section 3.2: one faulty element of each kind must go unnoticed by clients. */
class IntrusionTest {

    @TempDir
    Path home;
    Cluster cluster;

    @BeforeEach
    void start() throws Exception {
        cluster = new Cluster(home);
    }

    @AfterEach
    void stop() {
        cluster.close();
    }

    private static void await(String what, BooleanSupplier condition) throws InterruptedException {
        for (int i = 0; i < 600; i++) {
            if (condition.getAsBoolean()) {
                return;
            }
            Thread.sleep(100);
        }
        fail("Timed out: " + what);
    }

    private String inBranch(int server, int replica, String dn, String attribute) {
        try {
            Entry entry = cluster.servers[server].getEntry(dn + ",ou=r" + replica + ",o=fit");
            return entry == null ? null : entry.getAttributeValue(attribute);
        } catch (LDAPException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    void lyingReplicaIsOutvoted() throws Exception {
        cluster.fault(0, "lie"); // replica 0 is the initial leader
        ProtocolTest.assertRefused(ResultCode.INVALID_CREDENTIALS, () -> cluster.connect(ADMIN, "wrong"));
        try (LDAPConnection admin = cluster.admin()) {
            String dn = ProtocolTest.createUser(admin, "gil", "gil-password");
            assertEquals("Person gil", admin.getEntry(dn).getAttributeValue("cn"));
            assertNull(admin.getEntry(dn).getAttributeValue("description"));
        }
    }

    @Test
    void tamperedDirectoryIsRepaired() throws Exception {
        await("initial audit", () -> cluster.replicas[2].lastAudit().equals("intact"));
        // the intruder controls server 2: grants itself a password, removes and creates entries
        cluster.servers[2].modify(ADMIN + ",ou=r2,o=fit",
                new Modification(ModificationType.REPLACE, "userPassword", "hacked"));
        cluster.servers[2].delete("cn=admins,ou=groups," + BASE + ",ou=r2,o=fit");
        cluster.servers[2].add("dn: ou=backdoor," + BASE + ",ou=r2,o=fit", "objectClass: organizationalUnit",
                "ou: backdoor");
        ProtocolTest.assertRefused(ResultCode.INVALID_CREDENTIALS, () -> cluster.connect(ADMIN, "hacked"));
        cluster.admin().close();

        await("reactive recovery", () -> cluster.replicas[2].recoveries() > 0
                && cluster.replicas[2].lastAudit().equals("intact"));
        assertNull(inBranch(2, 2, "ou=backdoor," + BASE, "ou"));
        assertEquals("admins", inBranch(2, 2, "cn=admins,ou=groups," + BASE, "cn"));
        assertEquals(inBranch(1, 1, ADMIN, "userPassword"), inBranch(2, 2, ADMIN, "userPassword"));
    }

    @Test
    void crashedServerIsReplacedByItsStandby() throws Exception {
        try (LDAPConnection admin = cluster.admin()) {
            cluster.servers[3].shutDown(true);
            String dn = ProtocolTest.createUser(admin, "hugo", "hugo-password");
            assertEquals("Person hugo", admin.getEntry(dn).getAttributeValue("cn"));
            assertEquals("Person hugo", inBranch(2, 3, dn, "cn"));
            // comes back from scratch, as after a rejuvenation
            cluster.startServer(3);
            await("server up to date", () -> "Person hugo".equals(inBranch(3, 3, dn, "cn"))
                    && "Person hugo".equals(inBranch(3, 2, dn, "cn")));
        }
    }

    @Test
    void crashedReplicaCatchesUp() throws Exception {
        try (LDAPConnection admin = cluster.admin()) {
            cluster.replicas[1].close();
            Thread.sleep(1_000);
            // goes past a checkpoint (every 50 requests)
            for (int i = 0; i < 60; i++) {
                ProtocolTest.createUser(admin, "u" + i, "password-" + i);
            }
            cluster.startReplica(1);
            await("state transfer", () -> cluster.replicas[1].lastAudit().equals("intact"));
            assertEquals("Person u59", inBranch(1, 1, "uid=u59,ou=people," + BASE, "cn"));
            // now the recovered replica is needed to reach a quorum
            cluster.replicas[0].close();
            String dn = ProtocolTest.createUser(admin, "iris", "iris-password");
            assertEquals("Person iris", admin.getEntry(dn).getAttributeValue("cn"));
        }
    }

    @Test
    void clientsSwitchToTheOtherGateway() throws Exception {
        cluster.gateways[0].close();
        try (LDAPConnection admin = cluster.admin()) {
            assertEquals(cluster.ldapPorts[1], admin.getConnectedPort());
            assertNotNull(admin.getEntry(ADMIN));
        }
    }

    @Test
    void impostorsAreRejected() throws Exception {
        // same structure and names, but keys from another installation
        Path foreign = home.resolve("foreign");
        Provision.run(foreign, 4, 1, BASE, List.of("localhost"), "other-password");
        try (BftClient impostor = client(foreign.resolve("gateway1"), Identities.gateway(1), "a")) {
            assertNull(impostor.invoke(Envelope.Kind.LDAP, 1, 1, false, new byte[0], true));
        }
        // a legitimate gateway may not speak for another one, nor ask replicas for their state
        Path own = home.resolve("deploy/gateway1");
        try (BftClient impostor = client(own, Identities.gateway(2), "b")) {
            assertNull(impostor.invoke(Envelope.Kind.LDAP, 1, 1, false, new byte[0], true));
        }
        try (BftClient curious = client(own, Identities.gateway(1) + 500, "c")) {
            assertEquals(0, curious.invoke(Envelope.Kind.STATE, 0, 1, false, new byte[0], true).length);
        }
        cluster.admin().close();
    }

    private BftClient client(Path secrets, int id, String name) throws Exception {
        Path config = home.resolve("client-" + name);
        BftConfig.write(config, cluster.replicaAddresses(), secrets, "127.0.0.1", 50);
        assertTrue(Files.exists(config));
        return new BftClient(config, id, 1, 3, 1);
    }
}
