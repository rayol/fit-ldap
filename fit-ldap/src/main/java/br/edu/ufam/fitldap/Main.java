package br.edu.ufam.fitldap;

import br.edu.ufam.fitldap.gateway.GatewayServer;
import br.edu.ufam.fitldap.replica.ReplicaServer;
import br.edu.ufam.fitldap.tools.Benchmark;
import br.edu.ufam.fitldap.tools.ClusterStatus;
import br.edu.ufam.fitldap.tools.Populate;
import br.edu.ufam.fitldap.tools.Provision;
import br.edu.ufam.fitldap.web.WebConsole;

import java.security.Security;
import java.util.Arrays;

public final class Main {

    private Main() {
    }

    public static void main(String[] args) throws Exception {
        // containers get new addresses when recreated, so names must not be cached for long
        Security.setProperty("networkaddress.cache.ttl", "5");
        Security.setProperty("networkaddress.cache.negative.ttl", "1");
        Config config = Config.fromEnvironment();
        switch (args.length == 0 ? "" : args[0]) {
            case "replica" -> ReplicaServer.start(config);
            case "gateway" -> GatewayServer.start(config);
            case "web" -> WebConsole.start(config);
            case "provision" -> Provision.run(config);
            case "bench" -> Benchmark.run(config);
            case "load" -> Benchmark.load(config);
            case "populate" -> Populate.run(config, Arrays.copyOfRange(args, 1, args.length));
            case "status" -> System.exit(ClusterStatus.run(config, Arrays.copyOfRange(args, 1, args.length)));
            default -> {
                System.err.println("Usage: fit-ldap replica|gateway|web|provision|bench|load|populate|status");
                System.exit(2);
            }
        }
    }
}
