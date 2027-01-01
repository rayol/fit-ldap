package br.edu.ufam.fitldap.replica;

import com.unboundid.ldap.sdk.Entry;
import org.junit.jupiter.api.Test;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

/** What each vendor writes in its own way must become the same bytes. */
class CanonicalTest {

    private static Entry canonical(String... ldif) throws Exception {
        Entry entry = new Entry(ldif);
        return Canonical.entry(Canonical.dn(entry.getDN()), entry.getAttributes());
    }

    @Test
    void equivalentNamesBecomeEqual() throws Exception {
        assertEquals(Canonical.dn("uid=josé da silva,ou=people,dc=x"),
                Canonical.dn("UID = José  da Silva , OU=People,DC=X"));
        assertEquals(Canonical.dn("cn=a+sn=b,dc=x"), Canonical.dn("SN=B+CN=A,dc=x"));
    }

    @Test
    void equivalentEntriesBecomeEqual() throws Exception {
        Entry one = canonical("dn: cn=x,dc=y", "objectClass: person", "cn: x", "sn: José   da  Silva",
                "description: b", "description: a");
        Entry other = canonical("dn: CN=X,dc=y", "description: a", "description: b", "SN: José da Silva",
                "CN: x", "objectClass: PERSON", "objectClass: top", "entryUUID: 1");
        assertEquals(one.toLDIFString(), other.toLDIFString());
    }

    @Test
    void spacesOutsideTextAreKept() {
        byte[] password = "a  b ".getBytes(UTF_8);
        assertEquals(password, Canonical.text("userPassword", password, true));
        assertEquals("a b", new String(Canonical.text("cn", " a   b ".getBytes(UTF_8), true), UTF_8));
        assertEquals(" a ", new String(Canonical.text("cn", "  a  ".getBytes(UTF_8), false), UTF_8));
    }

    @Test
    void invalidEntriesAreRefused() throws Exception {
        assertNull(Canonical.violation(canonical("dn: cn=x,dc=y", "objectClass: person", "cn: x", "sn: x")));
        assertNotNull(Canonical.violation(canonical("dn: cn=x,dc=y", "objectClass: person", "cn: x")));
        assertNotNull(Canonical.violation(canonical("dn: cn=x,dc=y", "objectClass: posixGroup", "cn: x", "gidNumber: 1")));
    }
}
