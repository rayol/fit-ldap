package br.edu.ufam.fitldap.gateway;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FirewallTest {

    private final Firewall firewall = new Firewall(2, 3, 2);

    @Test
    void limitsConnectionsPerAddress() {
        assertTrue(firewall.connect("a"));
        assertTrue(firewall.connect("a"));
        assertFalse(firewall.connect("a"));
        assertTrue(firewall.connect("b"));
        firewall.disconnect("a");
        firewall.disconnect("a");
        assertTrue(firewall.connect("a"));
    }

    @Test
    void limitsRequestRate() throws Exception {
        for (int i = 0; i < 3; i++) {
            assertTrue(firewall.allowRequest("a"));
        }
        assertFalse(firewall.allowRequest("a"));
        assertTrue(firewall.allowRequest("b"));
        Thread.sleep(700);
        assertTrue(firewall.allowRequest("a"));
    }

    @Test
    void blocksPasswordGuessingWithoutLockingOutOthers() {
        firewall.bindResult("a", "uid=x, dc=y", false);
        assertTrue(firewall.allowBind("a", "uid=x,dc=y"));
        firewall.bindResult("a", "UID=x,dc=y", false);
        assertFalse(firewall.allowBind("a", "uid=x,dc=y"));
        assertTrue(firewall.allowBind("b", "uid=x,dc=y"));
        assertTrue(firewall.allowBind("a", "uid=z,dc=y"));
    }
}
