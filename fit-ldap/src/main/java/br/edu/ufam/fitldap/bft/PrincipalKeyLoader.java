package br.edu.ufam.fitldap.bft;

import bftsmart.tom.util.KeyLoader;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/** Loads keys/private and keys/public-N, where N is the principal that owns the process id. */
public final class PrincipalKeyLoader implements KeyLoader {

    private final Path directory;
    private final int processId;

    public PrincipalKeyLoader(Path configHome, int processId) {
        this.directory = configHome.resolve("keys");
        this.processId = processId;
    }

    @Override
    public PublicKey loadPublicKey(int id) throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        byte[] encoded = read("public-" + Identities.principal(id));
        return KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
    }

    @Override
    public PublicKey loadPublicKey() throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        return loadPublicKey(processId);
    }

    @Override
    public PrivateKey loadPrivateKey() throws IOException, NoSuchAlgorithmException, InvalidKeySpecException {
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(read("private")));
    }

    @Override
    public String getSignatureAlgorithm() {
        return "SHA256withECDSA";
    }

    private byte[] read(String name) throws IOException {
        return Base64.getDecoder().decode(Files.readString(directory.resolve(name)).strip());
    }
}
