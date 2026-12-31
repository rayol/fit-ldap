package br.edu.ufam.fitldap;

import com.unboundid.ldap.sdk.*;
import com.unboundid.ldap.sdk.controls.SubtreeDeleteRequestControl;
import com.unboundid.ldap.sdk.extensions.PasswordModifyExtendedRequest;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.function.Executable;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;

import static br.edu.ufam.fitldap.Cluster.ADMIN;
import static br.edu.ufam.fitldap.Cluster.BASE;
import static org.junit.jupiter.api.Assertions.*;

/** The service as seen by an ordinary LDAP client. */
class ProtocolTest {

    @TempDir
    static Path home;
    static Cluster cluster;

    @BeforeAll
    static void start() throws Exception {
        cluster = new Cluster(home);
    }

    @AfterAll
    static void stop() {
        cluster.close();
    }

    static void assertRefused(ResultCode expected, Executable operation) {
        assertEquals(expected, assertThrows(LDAPException.class, operation).getResultCode());
    }

    static String createUser(LDAPConnection admin, String uid, String password) throws Exception {
        String dn = "uid=" + uid + ",ou=people," + BASE;
        admin.add("dn: " + dn, "objectClass: inetOrgPerson", "cn: Person " + uid, "sn: " + uid,
                "userPassword: " + password);
        return dn;
    }

    @Test
    void authentication() throws Exception {
        cluster.admin().close();
        assertRefused(ResultCode.INVALID_CREDENTIALS, () -> cluster.connect(ADMIN, "wrong"));
        assertRefused(ResultCode.INVALID_CREDENTIALS, () -> cluster.connect("uid=nobody,ou=people," + BASE, "x"));
        // service accounts of the LDAP servers are not reachable through the gateway
        assertRefused(ResultCode.INVALID_CREDENTIALS, () -> cluster.connect("cn=replica0,o=fit", "x"));
        try (LDAPConnection c = cluster.connect(null, null)) {
            assertEquals(BASE, c.getRootDSE().getAttributeValue("namingContexts"));
            assertNotNull(c.getSchema().getObjectClass("inetOrgPerson"));
            assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
                    () -> c.search(BASE, SearchScope.SUB, "(objectClass=*)"));
        }
    }

    @Test
    void entryLifeCycle() throws Exception {
        try (LDAPConnection c = cluster.admin()) {
            String dn = "uid=Ana,ou=People," + BASE;
            // the RDN attribute and superior classes are implied; names and case vary
            c.add("dn: " + dn, "objectclass: inetOrgPerson", "CN: Ana Araújo", "SN: Araújo",
                    "userPassword: ana-secret");
            Entry ana = c.getEntry(dn);
            assertEquals("uid=ana,ou=people," + BASE, ana.getDN());
            assertEquals("Ana", ana.getAttributeValue("uid"));
            assertEquals("Ana Araújo", ana.getAttributeValue("cn"));
            assertTrue(ana.hasObjectClass("person") && ana.hasObjectClass("top"));
            assertFalse(ana.hasAttribute("userPassword"));
            assertRefused(ResultCode.ENTRY_ALREADY_EXISTS, () -> createUser(c, "ANA", "x"));

            c.modify(dn, new Modification(ModificationType.ADD, "mail", "ana@example.org", "a@example.org"));
            assertArrayEquals(new String[]{"a@example.org", "ana@example.org"},
                    c.getEntry(dn).getAttributeValues("mail"));
            assertRefused(ResultCode.ATTRIBUTE_OR_VALUE_EXISTS,
                    () -> c.modify(dn, new Modification(ModificationType.ADD, "mail", "ana@example.org")));
            assertRefused(ResultCode.OBJECT_CLASS_VIOLATION,
                    () -> c.modify(dn, new Modification(ModificationType.REPLACE, "sn")));
            assertRefused(ResultCode.OBJECT_CLASS_VIOLATION,
                    () -> c.modify(dn, new Modification(ModificationType.REPLACE, "doesNotExist", "x")));
            assertTrue(c.compare(dn, "sn", "araújo").compareMatched());
            assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, () -> c.compare(dn, "userPassword", "x"));

            c.modifyDN(dn, "uid=anab", true);
            assertNull(c.getEntry(dn));
            cluster.connect("uid=anab,ou=people," + BASE, "ana-secret").close();
            c.delete("uid=anab,ou=people," + BASE);
            assertRefused(ResultCode.NO_SUCH_OBJECT, () -> c.delete("uid=anab,ou=people," + BASE));
        }
    }

    @Test
    void trees() throws Exception {
        try (LDAPConnection c = cluster.admin()) {
            c.add("dn: ou=a," + BASE, "objectClass: organizationalUnit", "ou: a");
            c.add("dn: ou=b,ou=a," + BASE, "objectClass: organizationalUnit", "ou: b");
            assertRefused(ResultCode.NO_SUCH_OBJECT,
                    () -> c.add("dn: ou=x,ou=nothing," + BASE, "objectClass: organizationalUnit", "ou: x"));
            assertRefused(ResultCode.NOT_ALLOWED_ON_NONLEAF, () -> c.delete("ou=a," + BASE));
            assertRefused(ResultCode.UNWILLING_TO_PERFORM,
                    () -> c.modifyDN("ou=a," + BASE, "ou=a", true, "ou=b,ou=a," + BASE));
            DeleteRequest whole = new DeleteRequest("ou=a," + BASE);
            whole.addControl(new SubtreeDeleteRequestControl(true));
            assertRefused(ResultCode.UNAVAILABLE_CRITICAL_EXTENSION, () -> c.delete(whole));
            c.modifyDN("ou=b,ou=a," + BASE, "ou=b", true, BASE);
            assertNotNull(c.getEntry("ou=b," + BASE));
            c.delete("ou=a," + BASE);
            c.delete("ou=b," + BASE);
        }
    }

    @Test
    void searches() throws Exception {
        try (LDAPConnection c = cluster.admin()) {
            for (String name : List.of("carla", "bruno", "davi")) {
                createUser(c, "s-" + name, "any-password");
            }
            SearchResult all = c.search("ou=people," + BASE, SearchScope.ONE, "(uid=s-*)", "uid");
            assertEquals(List.of("s-bruno", "s-carla", "s-davi"),
                    all.getSearchEntries().stream().map(e -> e.getAttributeValue("uid")).toList());
            assertEquals(1, all.getSearchEntries().getFirst().getAttributes().size());
            SearchRequest limited = new SearchRequest("ou=people," + BASE, SearchScope.ONE, "(uid=s-*)");
            limited.setSizeLimit(2);
            LDAPSearchException e = assertThrows(LDAPSearchException.class, () -> c.search(limited));
            assertEquals(ResultCode.SIZE_LIMIT_EXCEEDED, e.getResultCode());
            assertEquals(2, e.getEntryCount());
            assertEquals(0, c.search(BASE, SearchScope.SUB, "(missingAttribute=1)").getEntryCount());
            assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
                    () -> c.search(BASE, SearchScope.SUB, "(&(uid=admin)(userPassword=*))"));
            assertRefused(ResultCode.NO_SUCH_OBJECT, () -> c.search("o=fit", SearchScope.SUB, "(objectClass=*)"));
        }
    }

    @Test
    void ordinaryUsers() throws Exception {
        try (LDAPConnection admin = cluster.admin()) {
            String eva = createUser(admin, "eva", "original-password");
            try (LDAPConnection c = cluster.connect(eva, "original-password")) {
                c.modify(eva, new Modification(ModificationType.REPLACE, "mobile", "92 9999-0000"));
                assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS,
                        () -> c.modify(eva, new Modification(ModificationType.REPLACE, "sn", "x")));
                assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, () -> c.modify("cn=admins,ou=groups," + BASE,
                        new Modification(ModificationType.ADD, "member", eva)));
                assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, () -> c.delete(ADMIN));
                // both usual ways of changing a password
                c.modify(eva, List.of(new Modification(ModificationType.DELETE, "userPassword", "original-password"),
                        new Modification(ModificationType.ADD, "userPassword", "password-two")));
                assertEquals(ResultCode.INVALID_CREDENTIALS, c.processExtendedOperation(
                        new PasswordModifyExtendedRequest("wrong", "password-three")).getResultCode());
                assertEquals(ResultCode.SUCCESS, c.processExtendedOperation(
                        new PasswordModifyExtendedRequest("password-two", "password-three")).getResultCode());
            }
            assertRefused(ResultCode.INVALID_CREDENTIALS, () -> cluster.connect(eva, "password-two"));
            LDAPConnection evas = cluster.connect(eva, "password-three");
            // promoted by group membership; loses access as soon as the entry is gone
            Modification join = new Modification(ModificationType.ADD, "member", "UID=eva, OU=people, " + BASE);
            admin.modify("cn=admins,ou=groups," + BASE, join);
            createUser(evas, "fabio", "any-password");
            admin.modify("cn=admins,ou=groups," + BASE, new Modification(ModificationType.DELETE, "member", eva));
            admin.delete(eva);
            assertRefused(ResultCode.UNAVAILABLE, () -> evas.search(BASE, SearchScope.BASE, "(objectClass=*)"));
            evas.close();
        }
    }

    @Test
    void sessionsAreIndependent() throws Exception {
        try (LDAPConnection admin = cluster.admin(); LDAPConnection anonymous = cluster.connect(null, null)) {
            assertNotNull(admin.getEntry(BASE));
            assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, () -> createUser(anonymous, "intruder", "x"));
            // a failed bind makes the connection anonymous again
            assertRefused(ResultCode.INVALID_CREDENTIALS, () -> admin.bind(ADMIN, "wrong"));
            assertRefused(ResultCode.INSUFFICIENT_ACCESS_RIGHTS, () -> createUser(admin, "intruder", "x"));
        }
    }
}
