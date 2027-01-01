package br.edu.ufam.fitldap;

import br.edu.ufam.fitldap.bft.Envelope;
import br.edu.ufam.fitldap.bft.Messages;
import br.edu.ufam.fitldap.replica.AccessPolicy;
import br.edu.ufam.fitldap.replica.Canonical;
import br.edu.ufam.fitldap.replica.DirectoryStateMachine;
import br.edu.ufam.fitldap.replica.DirectoryStateMachine.Order;
import br.edu.ufam.fitldap.replica.DirectoryStore;
import br.edu.ufam.fitldap.replica.LdapBackend;
import br.edu.ufam.fitldap.replica.PasswordHash;
import com.unboundid.asn1.ASN1OctetString;
import com.unboundid.ldap.protocol.*;
import com.unboundid.ldap.sdk.*;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Runs the same requests on real servers of different vendors and demands identical bytes, both in the
 * replies and in the resulting state. FIT_VENDORS lists them as vendor=host:port/replica/password.
 */
@EnabledIfEnvironmentVariable(named = "FIT_VENDORS", matches = ".+")
class DiversityTest {

    private static final String BASE = "dc=fit,dc=example";
    private static final String PEOPLE = "ou=people," + BASE;
    private static final String ADMIN = "uid=admin," + PEOPLE;
    private static final String GROUP = "cn=admins," + BASE;

    /** Decodes replies into something readable, so that a divergence points at the culprit. */
    private record Vendor(String name, DirectoryStateMachine machine, List<String> log) {
    }

    private final List<ProtocolOp> script = new ArrayList<>();

    private void add(String... ldif) throws Exception {
        Entry entry = new Entry(ldif);
        script.add(new AddRequestProtocolOp(entry.getDN(), new ArrayList<>(entry.getAttributes())));
    }

    private void search(String base, SearchScope scope, String filter, String... attributes) throws Exception {
        script.add(new SearchRequestProtocolOp(base, scope, DereferencePolicy.NEVER, 0, 0, false,
                Filter.create(filter), List.of(attributes)));
    }

    private void bind(String dn, String password) {
        script.add(new BindRequestProtocolOp(dn, password));
    }

    private void modify(String dn, Modification... changes) {
        script.add(new ModifyRequestProtocolOp(dn, List.of(changes)));
    }

    private void writeScript() throws Exception {
        bind(ADMIN, "wrong");
        bind(ADMIN, "password");
        search(BASE, SearchScope.SUB, "(objectClass=*)");
        add("dn: uid=José da Silva,OU=People," + BASE, "objectClass: inetOrgPerson", "cn:  José   da Silva",
                "cn: Zé", "sn: da Silva", "mail: Jose@Example.org", "telephoneNumber: +55 92 9999-0000",
                "description: comma, quotes \" and backslash \\, é", "userPassword: secret with accent é");
        add("dn: cn=One\\, Two\\+Thrée,ou=people," + BASE, "objectClass: person", "sn: x", "description: B", "description: a");
        add("dn: cn=multi+sn=value,ou=people," + BASE, "objectClass: person");
        add("dn: uid=posix,ou=people," + BASE, "objectClass: inetOrgPerson", "objectClass: posixAccount",
                "objectClass: shadowAccount", "cn: p", "sn: p", "uidNumber: 1000", "gidNumber: 100",
                "homeDirectory: /home/P", "loginShell: /bin/sh");
        add("dn: cn=g1," + BASE, "objectClass: groupOfNames",
                "member: UID=José da Silva , ou=People," + BASE, "member: " + ADMIN);
        add("dn: cn=g2," + BASE, "objectClass: groupOfUniqueNames", "uniqueMember: " + ADMIN, "owner: " + ADMIN);
        add("dn: o=org," + BASE, "objectClass: organization", "postalAddress: Rua A$Manaus", "l: Manaus", "st: AM");
        add("dn: cn=role,o=org," + BASE, "objectClass: organizationalRole", "roleOccupant: " + ADMIN);
        add("dn: l=Manaus,o=org," + BASE, "objectClass: locality");
        // refused: duplicate, orphan, no structural class, missing and unknown attributes, bad syntax
        add("dn: uid=POSIX,ou=people," + BASE, "objectClass: person", "cn: x", "sn: x");
        add("dn: uid=x,ou=nothing," + BASE, "objectClass: person", "cn: x", "sn: x");
        add("dn: dc=x," + BASE, "objectClass: dcObject");
        add("dn: cn=x," + BASE, "objectClass: person");
        add("dn: cn=x," + BASE, "objectClass: person", "sn: x", "foo: x");
        add("dn: cn=x," + BASE, "objectClass: person", "sn: x", "mail: x");
        add("dn: cn=x," + BASE, "objectClass: person", "sn: x", "seeAlso: not a dn");
        add("dn: cn=x," + BASE, "objectClass: groupOfNames");
        search(BASE, SearchScope.SUB, "(objectClass=*)");
        search(BASE, SearchScope.SUB, "(objectClass=*)", "1.1");
        search(BASE, SearchScope.ONE, "(objectClass=*)", "cn", "MEMBER");
        search(PEOPLE, SearchScope.SUB, "(CN=josé da silva)", "uid");
        search(PEOPLE, SearchScope.SUB, "(CN= JOSÉ   da silva )", "uid");
        search(PEOPLE, SearchScope.SUB, "(cn=josé   da*)", "uid");
        search(PEOPLE, SearchScope.SUB, "(mail=jose@*)", "mail");
        search(PEOPLE, SearchScope.SUB, "(&(objectClass=person)(!(uid=posix)))", "uid");
        search(PEOPLE, SearchScope.SUB, "(&(uidNumber>=999)(uidNumber<=1000))", "uid");
        search(PEOPLE, SearchScope.SUB, "(&(uidNumber=*)(!(uidNumber>=1001)))", "uid");
        search(PEOPLE, SearchScope.SUB, "(sn>=r)", "uid");
        search(PEOPLE, SearchScope.SUB, "(sn~=da silva)", "sn");
        search(BASE, SearchScope.SUB, "(member=uid=josé da silva,ou=people," + BASE + ")", "cn");
        search(BASE, SearchScope.SUB, "(|(foo=1)(cn=g1))", "cn");
        search(BASE, SearchScope.SUB, "(!(foo=1))", "cn");
        search(BASE, SearchScope.SUB, "(entryUUID=*)", "cn");
        search("ou=nothing," + BASE, SearchScope.SUB, "(cn=*)");

        String jose = "uid=josé da silva," + PEOPLE;
        modify(jose, new Modification(ModificationType.ADD, "mail", "other@example.org"),
                new Modification(ModificationType.DELETE, "telephoneNumber"),
                new Modification(ModificationType.REPLACE, "sn", "Silva"));
        modify(jose, new Modification(ModificationType.ADD, "jpegPhoto", new byte[]{-1, -40, 0, 1}));
        modify(jose, new Modification(ModificationType.ADD, "jpegPhoto",
                new byte[]{-1, -40, -1, -32, 0, 16, 'J', 'F', 'I', 'F', 0, 1, 1, -128}));
        modify(jose, new Modification(ModificationType.DELETE, "mail", "not@there"));
        modify(jose, new Modification(ModificationType.ADD, "mail", "OTHER@example.org"));
        modify(jose, new Modification(ModificationType.DELETE, "uid"));
        modify("uid=posix," + PEOPLE, new Modification(ModificationType.INCREMENT, "uidNumber", "5"));
        modify("cn=g1," + BASE, new Modification(ModificationType.DELETE, "member", jose));
        modify("cn=g1," + BASE, new Modification(ModificationType.DELETE, "member"));
        script.add(new CompareRequestProtocolOp(jose, "cn", new ASN1OctetString("ZÉ")));
        script.add(new CompareRequestProtocolOp(jose, "st", new ASN1OctetString("AM")));
        // renames: case only, keeping and dropping the old value, subtree, to another parent
        script.add(new ModifyDNRequestProtocolOp("uid=posix," + PEOPLE, "uid=POSIX", true, null));
        script.add(new ModifyDNRequestProtocolOp("uid=posix," + PEOPLE, "uid=new", false, null));
        script.add(new ModifyDNRequestProtocolOp("uid=new," + PEOPLE, "cn=other", true, BASE));
        script.add(new ModifyDNRequestProtocolOp("o=org," + BASE, "o=Café", true, null));
        script.add(new ModifyDNRequestProtocolOp("cn=g1," + BASE, "cn=g2", true, null));
        search(BASE, SearchScope.SUB, "(objectClass=*)");
        script.add(new DeleteRequestProtocolOp("o=café," + BASE));
        script.add(new DeleteRequestProtocolOp("l=manaus,o=café," + BASE));
        script.add(new DeleteRequestProtocolOp("l=manaus,o=café," + BASE));
        search(BASE, SearchScope.SUB, "(objectClass=*)");
        bind(jose, "secret with accent é");
        modify(jose, new Modification(ModificationType.REPLACE, "userPassword", "new password"));
        bind(jose, "secret with accent é");
        bind(jose, "new password");
        search(BASE, SearchScope.SUB, "(objectClass=*)", "*", "+");
    }

    private static List<Entry> seed() throws Exception {
        List<Entry> seed = new ArrayList<>();
        for (Entry e : List.of(new Entry("dn: " + BASE, "objectClass: domain", "dc: fit"),
                new Entry("dn: " + PEOPLE, "objectClass: organizationalUnit", "ou: people"),
                new Entry("dn: " + GROUP, "objectClass: groupOfNames", "cn: admins", "member: " + ADMIN),
                new Entry("dn: " + ADMIN, "objectClass: inetOrgPerson", "uid: admin", "cn: A", "sn: A",
                        "userPassword: " + PasswordHash.hash("password".getBytes(), new byte[8])))) {
            seed.add(Canonical.entry(Canonical.dn(e.getDN()), e.getAttributes()));
        }
        return seed;
    }

    @Test
    void vendorsAreIndistinguishable() throws Exception {
        writeScript();
        Map<String, Vendor> vendors = new LinkedHashMap<>();
        for (String item : System.getenv("FIT_VENDORS").split(",")) {
            String[] parts = item.split("/");
            DirectoryStore store = new DirectoryStore(List.of(new LdapBackend(parts[0],
                    "ou=r" + parts[1] + ",o=fit", "cn=replica" + parts[1] + ",o=fit", parts[2])), BASE);
            store.replaceAll(List.of()); // leftovers of a previous run
            store.initialize(seed());
            vendors.put(parts[0], new Vendor(parts[0],
                    new DirectoryStateMachine(store, BASE, AccessPolicy.of(GROUP, false, List.of("userPassword"))),
                    new ArrayList<>()));
        }
        List<String> differences = new ArrayList<>();
        Vendor reference = vendors.values().iterator().next();
        for (int i = 0; i < script.size(); i++) {
            byte[] request = Messages.encode(new LDAPMessage(i + 1, script.get(i)));
            Map<String, byte[]> replies = new LinkedHashMap<>();
            for (Vendor vendor : vendors.values()) {
                byte[] reply = vendor.machine().execute(
                        new Envelope(Envelope.Kind.LDAP, i, 1, i, false, request), 1000, new Order(1000, 5_000 + i, i));
                replies.put(vendor.name(), reply);
                if (!Arrays.equals(replies.get(reference.name()), reply)
                        || !Arrays.equals(reference.machine().snapshot(), vendor.machine().snapshot())) {
                    differences.add(script.get(i) + "\n    " + reference.name() + ": "
                            + Messages.decodeAll(replies.get(reference.name())) + "\n    " + vendor.name() + ": "
                            + Messages.decodeAll(reply) + "\n    same state: "
                            + Arrays.equals(reference.machine().snapshot(), vendor.machine().snapshot()));
                }
            }
            reference.log().add(script.get(i).getClass().getSimpleName().replace("RequestProtocolOp", "") + " -> "
                    + Messages.decodeAll(replies.get(reference.name())).getLast().getProtocolOp());
        }
        reference.log().forEach(System.out::println);
        assertTrue(differences.isEmpty(), differences.size() + " differences:\n" + String.join("\n", differences));
    }
}
