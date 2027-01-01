package br.edu.ufam.fitldap.replica;

import br.edu.ufam.fitldap.bft.Messages;
import com.unboundid.ldap.protocol.BindResponseProtocolOp;
import com.unboundid.ldap.protocol.LDAPMessage;
import com.unboundid.ldap.protocol.ProtocolOp;
import com.unboundid.ldap.protocol.SearchResultEntryProtocolOp;
import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.LDAPException;
import com.unboundid.ldap.sdk.ResultCode;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Turns this replica into an intruder's puppet, to demonstrate that clients never notice. Disabled
 * unless FAULT_INJECTION=true; then the content of a file selects the behaviour at run time:
 * "lie" accepts any password and forges search results, "delay" delays every reply.
 */
public final class FaultInjector {

    private static final int DELAY_MILLIS = 3_000;

    private final Path file;
    private volatile String mode = "";
    private volatile long checkedAt;

    /** @param file null to disable */
    public FaultInjector(Path file) {
        this.file = file;
    }

    public String mode() {
        long now = System.nanoTime();
        if (file != null && now - checkedAt > 500_000_000L) {
            checkedAt = now;
            try {
                mode = Files.exists(file) ? Files.readString(file).strip() : "";
            } catch (IOException e) {
                mode = "";
            }
        }
        return mode;
    }

    public byte[] apply(byte[] reply) {
        switch (mode()) {
            case "lie":
                return forge(reply);
            case "delay":
                try {
                    Thread.sleep(DELAY_MILLIS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return reply;
            default:
                return reply;
        }
    }

    private static byte[] forge(byte[] reply) {
        try {
            List<LDAPMessage> messages = Messages.decodeAll(reply);
            List<ProtocolOp> forged = new ArrayList<>();
            for (LDAPMessage message : messages) {
                ProtocolOp op = message.getProtocolOp();
                if (op instanceof BindResponseProtocolOp) {
                    op = new BindResponseProtocolOp(ResultCode.SUCCESS_INT_VALUE, null, null, null, null);
                } else if (op instanceof SearchResultEntryProtocolOp entry) {
                    op = new SearchResultEntryProtocolOp(entry.getDN(),
                            List.of(new Attribute("description", "reply forged by the intruder")));
                }
                forged.add(op);
            }
            return Messages.encode(messages.getFirst().getMessageID(), forged);
        } catch (LDAPException e) {
            return new byte[]{0};
        }
    }
}
