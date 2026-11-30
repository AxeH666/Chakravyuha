package org.chakravyuh.compat;

import java.io.IOException;
import java.nio.file.Path;
import java.security.KeyStore;
import org.json.JSONObject;

final class InstallationProof {
    private static final String ALIAS = "oppo-resource-installation-v1";
    private static final String DOMAIN = "CHAKRAVYUH-ANDROID-FILE-PREPARATION-v1\0";

    static String keyDigest(KeyStore keys) throws Exception {
        return Probe.hex(java.security.MessageDigest.getInstance("SHA-256").digest(
                keys.getCertificate(ALIAS).getPublicKey().getEncoded()));
    }

    static synchronized String create(KeyStore keys, Path directory, String nonce, String pin,
                                      String expectedDigest) throws Exception {
        String digest = FixtureFile.commitment(directory);
        if (!digest.equals(expectedDigest)) throw new IOException("Local commitment changed");
        String origin = InstallationChallenge.obtain(directory, nonce, keys.containsAlias(ALIAS),
                challenge -> HardwareProof.generate(ALIAS, challenge));
        String body = "{\"file_bytes\":4096,\"file_sha256\":\"" + digest
                + "\",\"key_challenge\":\"" + origin + "\",\"nonce\":\"" + nonce
                + "\",\"tls_sha256\":\"" + pin + "\"}";
        return HardwareProof.signed(keys, ALIAS, DOMAIN, body).put("commitment", new JSONObject(body)).toString();
    }
}
