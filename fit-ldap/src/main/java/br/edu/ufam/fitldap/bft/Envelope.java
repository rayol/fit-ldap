package br.edu.ufam.fitldap.bft;

import java.nio.ByteBuffer;

/**
 * What travels inside a BFT-SMaRt request. The gateway wraps the original LDAP message without
 * interpreting it, adding only what replicas need to track the client connection.
 *
 * @param counter      strictly increasing per BFT client id; lets replicas discard replayed requests
 * @param connectionId random id of the LDAP connection (or the target replica, for STATE)
 * @param requestId    position of the request in the connection; a retransmission keeps it
 * @param bound        the gateway believes this connection is authenticated
 */
public record Envelope(Kind kind, long counter, long connectionId, long requestId, boolean bound, byte[] ldap) {

    public enum Kind {
        /** An LDAP request. */
        LDAP,
        /** The client disconnected: forget its session. */
        CLOSE,
        /** Replicas repair their LDAP servers and answer with a digest of their state. */
        AUDIT,
        /** Reactive recovery: the target replica reinstalls the state voted by the others. */
        STATE
    }

    private static final byte VERSION = 1;
    private static final int HEADER = 3 + 3 * Long.BYTES;

    public byte[] encode() {
        return ByteBuffer.allocate(HEADER + ldap.length)
                .put(VERSION).put((byte) kind.ordinal()).put((byte) (bound ? 1 : 0))
                .putLong(counter).putLong(connectionId).putLong(requestId)
                .put(ldap).array();
    }

    public static Envelope decode(byte[] data) {
        if (data.length < HEADER || data[0] != VERSION || data[1] < 0 || data[1] >= Kind.values().length) {
            throw new IllegalArgumentException("Invalid envelope");
        }
        ByteBuffer in = ByteBuffer.wrap(data, 1, data.length - 1);
        Kind kind = Kind.values()[in.get()];
        boolean bound = in.get() == 1;
        long counter = in.getLong();
        long connection = in.getLong();
        long request = in.getLong();
        byte[] ldap = new byte[in.remaining()];
        in.get(ldap);
        return new Envelope(kind, counter, connection, request, bound, ldap);
    }
}
