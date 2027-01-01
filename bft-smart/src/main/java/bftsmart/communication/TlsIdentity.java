package bftsmart.communication;

import bftsmart.reconfiguration.util.TOMConfiguration;

import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;
import javax.net.ssl.*;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Enumeration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * FIT-LDAP: binds BFT-SMaRt process ids to X.509 certificates, so that every channel
 * (replica-replica and gateway-replica) is encrypted and mutually authenticated.
 *
 * Each node owns a PKCS#12 key store with its private key and the self-signed certificates of its
 * peers. The certificate of principal N has the subject CN "fit-N".
 */
public final class TlsIdentity {

	/** Only the container format needs a password; the file is protected by its permissions. */
	private static final char[] STORE_PASSWORD = "fit-ldap".toCharArray();
	private static final String CN_PREFIX = "fit-";

	/**
	 * Reading a key store takes thousands of hash iterations, and clients ask for a context at each attempt to
	 * reconnect, in the threads that carry the traffic of the other replicas.
	 */
	private static final Map<String, SSLContext> CONTEXTS = new ConcurrentHashMap<>();

	private TlsIdentity() {
	}

	/**
	 * Ids below 1000 are replicas. Clients use blocks of 1000 ids (a pool of proxies) that belong
	 * to a single principal: 1000..1999 is principal 1000, and so on.
	 */
	public static int principal(int processId) {
		return processId < 1000 ? processId : processId - processId % 1000;
	}

	/** Context that trusts only the certificate of the given process. */
	public static SSLContext contextFor(TOMConfiguration conf, int remoteId)
			throws GeneralSecurityException, IOException {
		String cn = CN_PREFIX + principal(remoteId);
		String key = cn + " " + conf.getSSLTLSKeyStore();
		SSLContext context = CONTEXTS.get(key);
		if (context == null) {
			context = context(conf, cn);
			CONTEXTS.put(key, context);
		}
		return context;
	}

	/** Context that trusts every known peer; the caller must then check {@link #isPeer}. */
	public static SSLContext contextForAll(TOMConfiguration conf) throws GeneralSecurityException, IOException {
		return context(conf, null);
	}

	private static SSLContext context(TOMConfiguration conf, String onlyCn)
			throws GeneralSecurityException, IOException {
		KeyStore ks = KeyStore.getInstance("PKCS12");
		try (FileInputStream in = new FileInputStream(conf.getSSLTLSKeyStore())) {
			ks.load(in, STORE_PASSWORD);
		}
		KeyStore trust = KeyStore.getInstance("PKCS12");
		trust.load(null, null);
		for (Enumeration<String> aliases = ks.aliases(); aliases.hasMoreElements(); ) {
			String alias = aliases.nextElement();
			Certificate cert = ks.getCertificate(alias);
			if (onlyCn == null || onlyCn.equals(commonName((X509Certificate) cert))) {
				trust.setCertificateEntry(alias, cert);
			}
		}
		if (trust.size() == 0) {
			throw new GeneralSecurityException("No certificate for " + onlyCn + " in " + conf.getSSLTLSKeyStore());
		}
		KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
		kmf.init(ks, STORE_PASSWORD);
		TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
		tmf.init(trust);
		SSLContext context = SSLContext.getInstance(conf.getSSLTLSProtocolVersion());
		context.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
		return context;
	}

	/** True if the authenticated peer of this session may speak for the given process id. */
	public static boolean isPeer(SSLSession session, int processId) {
		try {
			X509Certificate cert = (X509Certificate) session.getPeerCertificates()[0];
			return (CN_PREFIX + principal(processId)).equals(commonName(cert));
		} catch (SSLPeerUnverifiedException e) {
			return false;
		}
	}

	private static String commonName(X509Certificate cert) {
		try {
			for (Rdn rdn : new LdapName(cert.getSubjectX500Principal().getName()).getRdns()) {
				if (rdn.getType().equalsIgnoreCase("CN")) {
					return String.valueOf(rdn.getValue());
				}
			}
		} catch (javax.naming.InvalidNameException e) {
			// falls through: not one of ours
		}
		return "";
	}
}
