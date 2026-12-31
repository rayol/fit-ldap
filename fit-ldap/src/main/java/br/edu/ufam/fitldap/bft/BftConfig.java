package br.edu.ufam.fitldap.bft;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/** Generates the BFT-SMaRt configuration directory from the list of replicas. */
public final class BftConfig {

    public static final int CLIENT_PORT = 11000;

    private BftConfig() {
    }

    /**
     * @param replicas host:port of each replica; the port + 1 is used between replicas
     * @param secrets  directory holding keystore.p12 and keys/
     */
    public static Path write(Path home, List<String> replicas, Path secrets, String bindAddress,
                             int checkpointPeriod) throws IOException {
        int n = replicas.size();
        int f = (n - 1) / 3;
        if (f < 1 || n != 3 * f + 1) {
            throw new IllegalArgumentException("3f+1 replicas are required (4, 7, 10...), but there are " + n);
        }
        Files.createDirectories(home);
        // the last known view must not survive a restart: hosts.config is the source of truth
        Files.deleteIfExists(home.resolve("currentView"));

        StringBuilder hosts = new StringBuilder();
        StringBuilder view = new StringBuilder();
        for (int id = 0; id < n; id++) {
            String[] address = replicas.get(id).split(":");
            int port = address.length > 1 ? Integer.parseInt(address[1]) : CLIENT_PORT;
            hosts.append(id).append(' ').append(address[0]).append(' ').append(port).append(' ')
                    .append(port + 1).append('\n');
            view.append(id == 0 ? "" : ",").append(id);
        }
        Files.writeString(home.resolve("hosts.config"), hosts);

        Path keys = home.resolve("keys");
        if (!Files.exists(keys)) {
            Files.createSymbolicLink(keys, secrets.resolve("keys").toAbsolutePath());
        }
        Files.writeString(home.resolve("system.config"), """
                system.servers.num = %d
                system.servers.f = %d
                system.initial.view = %s
                system.bft = true
                system.ttp.id = 999
                system.communication.bindaddress = %s
                system.communication.defaultkeys = false
                system.communication.useSignatures = 1
                system.communication.signatureAlgorithm = SHA256withECDSA
                system.communication.signatureAlgorithmProvider = SunEC
                system.communication.hashAlgorithm = SHA-256
                system.communication.hashAlgorithmProvider = SUN
                system.communication.secretKeyAlgorithm = PBKDF2WithHmacSHA1
                system.communication.secretKeyAlgorithmProvider = SunJCE
                system.communication.useSenderThread = true
                system.communication.useControlFlow = 1000
                system.communication.maxRequestSize = 5000000
                system.communication.inQueueSize = 100000
                system.communication.outQueueSize = 100000
                system.ssltls.protocol_version = TLSv1.2
                system.ssltls.key_store_file = %s
                system.ssltls.enabled_ciphers = TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
                system.totalordermulticast.timeout = 4000
                system.totalordermulticast.maxbatchsize = 400
                system.totalordermulticast.maxBatchSizeInBytes = 10000000
                system.totalordermulticast.nonces = 0
                system.totalordermulticast.state_transfer = true
                system.totalordermulticast.log = true
                system.totalordermulticast.log_to_disk = false
                system.totalordermulticast.checkpoint_period = %d
                system.totalordermulticast.global_checkpoint_period = 120000
                system.totalordermulticast.highMark = 10000
                system.totalordermulticast.revival_highMark = 10
                system.totalordermulticast.timeout_highMark = 200
                system.numrepliers = 8
                system.shutdownhook = false
                system.client.invokeOrderedTimeout = 10
                # makes clients wait for 2f+1 (instead of f+1) matching replies, as the paper requires
                system.optimizations.readonly_requests = true
                """.formatted(n, f, view, bindAddress, secrets.resolve("keystore.p12").toAbsolutePath(),
                checkpointPeriod));
        return home;
    }
}
