package br.edu.ufam.fitldap.tools;

import br.edu.ufam.fitldap.Config;
import br.edu.ufam.fitldap.bft.Identities;
import br.edu.ufam.fitldap.replica.Canonical;
import br.edu.ufam.fitldap.replica.PasswordHash;
import com.unboundid.ldap.sdk.DN;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.RDN;
import com.unboundid.ldif.LDIFRecord;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;

import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Generates every secret of an installation, one directory per node, so that breaking into a node
 * reveals only its own keys: deploy/replicaN, deploy/gatewayN, deploy/ldapN and deploy/public.
 */
public final class Provision {

    private static final char[] STORE_PASSWORD = "fit-ldap".toCharArray();
    private static final Duration VALIDITY = Duration.ofDays(3650);
    private static final SecureRandom RANDOM = new SecureRandom();

    private record Identity(int principal, KeyPair keys, X509Certificate certificate) {
    }

    private Provision() {
    }

    public static void run(Config config) throws Exception {
        run(Path.of(config.get("OUTPUT_DIR", "/deploy")), config.integer("REPLICA_COUNT", 4),
                config.integer("GATEWAY_COUNT", 2), Canonical.dn(config.require("BASE_DN")),
                config.list("TLS_NAMES", "localhost"), config.get("ADMIN_PASSWORD", null));
    }

    /** @return the password of the administrator */
    public static String run(Path output, int replicas, int gateways, String base, List<String> tlsNames,
                             String adminPassword) throws Exception {
        if (Files.exists(output.resolve("public"))) {
            throw new IllegalStateException(output + " already holds an installation");
        }
        Map<Integer, Identity> identities = new TreeMap<>();
        for (int i = 0; i < replicas; i++) {
            create(identities, i);
            create(identities, Identities.auditor(i));
        }
        for (int g = 1; g <= gateways; g++) {
            create(identities, Identities.gateway(g));
        }
        for (int i = 0; i < replicas; i++) {
            Path node = output.resolve("replica" + i);
            writeIdentity(node, identities.get(i), identities);
            writeIdentity(node.resolve("auditor"), identities.get(Identities.auditor(i)), identities);
            // the same replica has one account per LDAP server, all with this password
            writeSecret(node.resolve("ldap-password"), randomPassword());
        }

        KeyPair caKeys = keyPair();
        X509Certificate ca = certificate("FIT-LDAP CA", caKeys, "FIT-LDAP CA", caKeys.getPrivate(), true, List.of());
        writeSecret(output.resolve("ca/ca.key"), pem("PRIVATE KEY", caKeys.getPrivate().getEncoded()));
        for (int g = 1; g <= gateways; g++) {
            Path node = output.resolve("gateway" + g);
            writeIdentity(node, identities.get(Identities.gateway(g)), identities);
            List<String> names = new ArrayList<>(tlsNames);
            names.add("gateway" + g);
            KeyPair keys = keyPair();
            X509Certificate certificate =
                    certificate("gateway" + g, keys, "FIT-LDAP CA", caKeys.getPrivate(), false, names);
            KeyStore store = emptyStore();
            store.setKeyEntry("tls", keys.getPrivate(), STORE_PASSWORD, new Certificate[]{certificate, ca});
            writeStore(node.resolve("tls.p12"), store);
        }
        for (int i = 0; i < replicas; i++) {
            Path node = output.resolve("ldap" + i);
            writeSecret(node.resolve("root-password"), randomPassword());
            for (int r : clientsOf(i, replicas)) {
                writeSecret(node.resolve("replica" + r + "-password"),
                        Files.readString(output.resolve("replica" + r + "/ldap-password")));
            }
        }

        String password = adminPassword == null ? randomPassword() : adminPassword;
        writeSecret(output.resolve("admin-password.txt"), password);
        Path shared = output.resolve("public");
        writeSecret(shared.resolve("ca.crt"), pem("CERTIFICATE", ca.getEncoded()));
        writeSecret(shared.resolve("seed.ldif"), seed(base, password));
        return password;
    }

    /** Replicas are paired, and each uses the server of the other as its alternative path. */
    public static List<Integer> clientsOf(int server, int replicas) {
        int pair = server ^ 1;
        return pair < replicas ? List.of(server, pair) : List.of(server);
    }

    private static String seed(String base, String password) throws Exception {
        RDN rdn = new DN(base).getRDN();
        String type = rdn.getAttributeNames()[0];
        String baseClass = switch (type) {
            case "dc" -> "domain";
            case "o" -> "organization";
            case "ou" -> "organizationalUnit";
            default -> throw new IllegalArgumentException("BASE_DN must start with dc=, o= or ou=");
        };
        byte[] salt = new byte[PasswordHash.SALT_LENGTH];
        RANDOM.nextBytes(salt);
        String admin = "uid=admin,ou=people," + base;
        List<Entry> entries = List.of(
                new Entry("dn: " + base, "objectClass: top", "objectClass: " + baseClass,
                        type + ": " + rdn.getAttributeValues()[0]),
                new Entry("dn: ou=people," + base, "objectClass: organizationalUnit", "ou: people"),
                new Entry("dn: ou=groups," + base, "objectClass: organizationalUnit", "ou: groups"),
                new Entry("dn: " + admin, "objectClass: inetOrgPerson", "uid: admin", "cn: Administrator",
                        "sn: Administrator",
                        "userPassword: " + PasswordHash.hash(password.getBytes(StandardCharsets.UTF_8), salt)),
                new Entry("dn: cn=admins,ou=groups," + base, "objectClass: groupOfNames", "cn: admins",
                        "description: Members manage the whole directory", "member: " + admin));
        StringBuilder ldif = new StringBuilder();
        for (LDIFRecord entry : entries) {
            ldif.append(entry.toLDIFString()).append('\n');
        }
        return ldif.toString();
    }

    private static void create(Map<Integer, Identity> identities, int principal) throws Exception {
        KeyPair keys = keyPair();
        String name = "fit-" + principal;
        identities.put(principal, new Identity(principal, keys,
                certificate(name, keys, name, keys.getPrivate(), false, List.of())));
    }

    private static void writeIdentity(Path node, Identity self, Map<Integer, Identity> all) throws Exception {
        KeyStore store = emptyStore();
        store.setKeyEntry("self", self.keys().getPrivate(), STORE_PASSWORD, new Certificate[]{self.certificate()});
        Base64.Encoder base64 = Base64.getEncoder();
        for (Identity peer : all.values()) {
            if (peer.principal() != self.principal()) {
                store.setCertificateEntry("peer-" + peer.principal(), peer.certificate());
            }
            writeSecret(node.resolve("keys/public-" + peer.principal()),
                    base64.encodeToString(peer.keys().getPublic().getEncoded()));
        }
        writeStore(node.resolve("keystore.p12"), store);
        writeSecret(node.resolve("keys/private"), base64.encodeToString(self.keys().getPrivate().getEncoded()));
    }

    private static KeyPair keyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"), RANDOM);
        return generator.generateKeyPair();
    }

    private static X509Certificate certificate(String name, KeyPair keys, String issuer, PrivateKey issuerKey,
                                               boolean ca, List<String> dnsNames) throws Exception {
        Instant now = Instant.now();
        var builder = new JcaX509v3CertificateBuilder(new X500Name("CN=" + issuer),
                new BigInteger(120, RANDOM), Date.from(now.minus(Duration.ofDays(1))),
                Date.from(now.plus(VALIDITY)), new X500Name("CN=" + name), keys.getPublic());
        if (ca) {
            builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(0));
        }
        if (!dnsNames.isEmpty()) {
            GeneralName[] names = dnsNames.stream()
                    .map(n -> new GeneralName(n.matches("[0-9.]+|.*:.*") ? GeneralName.iPAddress : GeneralName.dNSName, n))
                    .toArray(GeneralName[]::new);
            builder.addExtension(Extension.subjectAlternativeName, false, new GeneralNames(names));
        }
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder("SHA256withECDSA").build(issuerKey)));
    }

    private static KeyStore emptyStore() throws Exception {
        KeyStore store = KeyStore.getInstance("PKCS12");
        store.load(null, null);
        return store;
    }

    private static void writeStore(Path file, KeyStore store) throws Exception {
        writeSecret(file, "");
        try (OutputStream out = Files.newOutputStream(file)) {
            store.store(out, STORE_PASSWORD);
        }
    }

    private static void writeSecret(Path file, String content) throws IOException {
        Files.createDirectories(file.getParent(),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        Files.writeString(file, content);
    }

    private static String pem(String type, byte[] der) {
        return "-----BEGIN " + type + "-----\n" + Base64.getMimeEncoder(64, new byte[]{'\n'}).encodeToString(der)
                + "\n-----END " + type + "-----\n";
    }

    private static String randomPassword() {
        byte[] bytes = new byte[18];
        RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }
}
