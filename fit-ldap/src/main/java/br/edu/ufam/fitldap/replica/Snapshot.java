package br.edu.ufam.fitldap.replica;

import com.unboundid.ldap.sdk.Attribute;
import com.unboundid.ldap.sdk.Entry;
import com.unboundid.ldap.sdk.LDAPException;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.SortedMap;
import java.util.TreeMap;

/**
 * Complete state of a replica: directory (password hashes included), client sessions and request
 * counters. Correct replicas produce the same bytes, whatever LDAP server they use.
 */
public record Snapshot(List<Entry> entries, SortedMap<String, Session> sessions, SortedMap<Integer, Long> counters) {

    /**
     * @param lastRequest id of the last write of the connection, kept with its reply so that a
     *                    retransmission does not execute twice
     */
    public record Session(String dn, long lastUsed, long lastRequest, byte[] lastReply) {
    }

    public byte[] encode() {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DataOutputStream out = new DataOutputStream(bytes)) {
            out.writeInt(entries.size());
            for (Entry entry : entries) {
                writeEntry(out, entry);
            }
            out.writeInt(sessions.size());
            for (Map.Entry<String, Session> item : sessions.entrySet()) {
                Session session = item.getValue();
                out.writeUTF(item.getKey());
                writeBytes(out, session.dn().getBytes(java.nio.charset.StandardCharsets.UTF_8));
                out.writeLong(session.lastUsed());
                out.writeLong(session.lastRequest());
                writeBytes(out, session.lastReply());
            }
            out.writeInt(counters.size());
            for (Map.Entry<Integer, Long> item : counters.entrySet()) {
                out.writeInt(item.getKey());
                out.writeLong(item.getValue());
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return bytes.toByteArray();
    }

    public static Snapshot decode(byte[] data) {
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(data))) {
            List<Entry> entries = new ArrayList<>();
            for (int n = in.readInt(); n > 0; n--) {
                entries.add(readEntry(in));
            }
            TreeMap<String, Session> sessions = new TreeMap<>();
            for (int n = in.readInt(); n > 0; n--) {
                String key = in.readUTF();
                String dn = new String(readBytes(in), java.nio.charset.StandardCharsets.UTF_8);
                sessions.put(key, new Session(dn, in.readLong(), in.readLong(), readBytes(in)));
            }
            TreeMap<Integer, Long> counters = new TreeMap<>();
            for (int n = in.readInt(); n > 0; n--) {
                counters.put(in.readInt(), in.readLong());
            }
            return new Snapshot(entries, sessions, counters);
        } catch (IOException | LDAPException e) {
            throw new IllegalArgumentException("Invalid state", e);
        }
    }

    static boolean equal(Entry a, Entry b) {
        if (a.getAttributes().size() != b.getAttributes().size()) {
            return false;
        }
        Iterator<Attribute> other = b.getAttributes().iterator();
        for (Attribute attribute : a.getAttributes()) {
            Attribute match = other.next();
            if (!attribute.getName().equals(match.getName())
                    || !Arrays.deepEquals(attribute.getValueByteArrays(), match.getValueByteArrays())) {
                return false;
            }
        }
        return true;
    }

    public static byte[] digest(byte[] encoded) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(encoded);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private static void writeEntry(DataOutputStream out, Entry entry) throws IOException {
        out.writeUTF(entry.getDN());
        out.writeInt(entry.getAttributes().size());
        for (Attribute attribute : entry.getAttributes()) {
            out.writeUTF(attribute.getName());
            byte[][] values = attribute.getValueByteArrays();
            out.writeInt(values.length);
            for (byte[] value : values) {
                writeBytes(out, value);
            }
        }
    }

    private static Entry readEntry(DataInputStream in) throws IOException, LDAPException {
        String dn = in.readUTF();
        List<Attribute> attributes = new ArrayList<>();
        for (int n = in.readInt(); n > 0; n--) {
            String name = in.readUTF();
            byte[][] values = new byte[in.readInt()][];
            for (int i = 0; i < values.length; i++) {
                values[i] = readBytes(in);
            }
            attributes.add(new Attribute(name, values));
        }
        return Canonical.entry(dn, attributes);
    }

    private static void writeBytes(DataOutputStream out, byte[] value) throws IOException {
        out.writeInt(value.length);
        out.write(value);
    }

    private static byte[] readBytes(DataInputStream in) throws IOException {
        byte[] value = new byte[in.readInt()];
        in.readFully(value);
        return value;
    }
}
