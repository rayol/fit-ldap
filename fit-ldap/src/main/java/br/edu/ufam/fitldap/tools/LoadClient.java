package br.edu.ufam.fitldap.tools;

import br.edu.ufam.fitldap.Config;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.FailoverServerSet;
import com.unboundid.ldap.sdk.LDAPConnection;
import com.unboundid.ldap.sdk.LDAPConnectionOptions;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ResultCode;

import java.util.List;

/** What the evaluation tools share: the addresses, the administrator and the branch they work in. */
final class LoadClient {

    final String base;
    /** Holds everything the evaluation creates, except the people of "populate". */
    final String branch;
    private final FailoverServerSet gateways;
    private final String user;
    private final String password;

    LoadClient(Config config) {
        base = config.require("BASE_DN");
        branch = "ou=benchmark," + base;
        user = config.get("BENCH_USER", "uid=admin,ou=people," + base);
        password = config.secret("BENCH_PASSWORD");
        // the first one that answers is used, so the order decides which gateway is measured
        List<String> hosts = config.list("LDAP_HOST", "gateway1");
        int[] ports = hosts.stream()
                .mapToInt(host -> host.contains(":") ? Integer.parseInt(host.split(":")[1])
                        : config.integer("LDAP_PORT", 389)).toArray();
        LDAPConnectionOptions options = new LDAPConnectionOptions();
        options.setConnectTimeoutMillis(5_000);
        options.setResponseTimeoutMillis(45_000);
        gateways = new FailoverServerSet(hosts.stream().map(host -> host.split(":")[0]).toArray(String[]::new),
                ports, options);
    }

    LDAPConnection connect() throws LDAPException {
        LDAPConnection connection = gateways.getConnection();
        try {
            connection.bind(user, password);
            return connection;
        } catch (LDAPException e) {
            connection.close();
            throw e;
        }
    }

    /** @return false if the entry already existed */
    static boolean addIfMissing(LDAPConnection connection, Entry entry) throws LDAPException {
        try {
            connection.add(entry);
            return true;
        } catch (LDAPException e) {
            if (!e.getResultCode().equals(ResultCode.ENTRY_ALREADY_EXISTS)) {
                throw e;
            }
            return false;
        }
    }

    /** @return false if there was no such entry */
    static boolean deleteIfPresent(LDAPConnection connection, String dn) throws LDAPException {
        try {
            connection.delete(dn);
            return true;
        } catch (LDAPException e) {
            if (!e.getResultCode().equals(ResultCode.NO_SUCH_OBJECT)) {
                throw e;
            }
            return false;
        }
    }

    static Entry unit(String name, String parent, Attribute... more) {
        Entry entry = new Entry("ou=" + name + "," + parent, new Attribute("objectClass", "organizationalUnit"),
                new Attribute("ou", name));
        for (Attribute attribute : more) {
            entry.addAttribute(attribute);
        }
        return entry;
    }
}
