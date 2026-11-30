package org.chakravyuh.compat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import org.json.JSONObject;

final class InstallationProof {
    private static final String ALIAS = "oppo-resource-installation-v1";
    private static final String DOMAIN = "CHAKRAVYUH-ANDROID-FILE-PREPARATION-v1\0";

    static synchronized String create(KeyStore keys, Path directory, String nonce, String pin,
                                      String expectedDigest) throws Exception {
        String digest = FixtureFile.commitment(directory);
        if (!digest.equals(expectedDigest)) throw new IOException("Local commitment changed");
        Path record = directory.resolve("installation-key-challenge");
        if (!keys.containsAlias(ALIAS)) {
            // A prior interrupted or lost key needs explicit recovery. Recreating
            // the installation identity under the same file record is unsafe.
            Files.write(record, nonce.getBytes(StandardCharsets.US_ASCII),
                    java.nio.file.StandardOpenOption.CREATE_NEW, java.nio.file.StandardOpenOption.WRITE);
            HardwareProof.generate(ALIAS, nonce);
        }
        if (Files.size(record) != 64) throw new IOException("Invalid installation key record");
        String origin = new String(Files.readAllBytes(record), StandardCharsets.US_ASCII);
        if (!origin.matches("[0-9a-f]{64}")) throw new IOException("Invalid installation challenge");
        String body = "{\"file_bytes\":4096,\"file_sha256\":\"" + digest
                + "\",\"key_challenge\":\"" + origin + "\",\"nonce\":\"" + nonce
                + "\",\"tls_sha256\":\"" + pin + "\"}";
        return HardwareProof.signed(keys, ALIAS, DOMAIN, body).put("commitment", new JSONObject(body)).toString();
    }
}
