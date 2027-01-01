package br.edu.ufam.fitldap.replica;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;
import java.util.Base64;

/**
 * {SSHA512} hashes, understood by all four directory servers. Replicas hash passwords themselves,
 * with the same salt everywhere: if each server hashed on its own, states would never match.
 */
public final class PasswordHash {

    private static final String PREFIX = "{SSHA512}";
    private static final int DIGEST_LENGTH = 64;
    public static final int SALT_LENGTH = 8;

    private PasswordHash() {
    }

    public static String hash(byte[] password, byte[] salt) {
        byte[] digest = digest(password, salt);
        byte[] all = Arrays.copyOf(digest, digest.length + salt.length);
        System.arraycopy(salt, 0, all, digest.length, salt.length);
        return PREFIX + Base64.getEncoder().encodeToString(all);
    }

    public static boolean isHash(String value) {
        return decode(value) != null;
    }

    public static boolean verify(byte[] password, String stored) {
        byte[] all = decode(stored);
        if (all == null) {
            return false;
        }
        byte[] salt = Arrays.copyOfRange(all, DIGEST_LENGTH, all.length);
        return MessageDigest.isEqual(Arrays.copyOf(all, DIGEST_LENGTH), digest(password, salt));
    }

    private static byte[] decode(String value) {
        if (!value.startsWith(PREFIX)) {
            return null;
        }
        try {
            byte[] all = Base64.getDecoder().decode(value.substring(PREFIX.length()));
            return all.length > DIGEST_LENGTH ? all : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static byte[] digest(byte[] password, byte[] salt) {
        MessageDigest sha = sha512();
        sha.update(password);
        return sha.digest(salt);
    }

    private static MessageDigest sha512() {
        try {
            return MessageDigest.getInstance("SHA-512");
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Salt derived from data every replica agrees on, but unique per ordered request. */
    public static byte[] salt(String context) {
        return Arrays.copyOf(sha512().digest(context.getBytes(StandardCharsets.UTF_8)), SALT_LENGTH);
    }
}
