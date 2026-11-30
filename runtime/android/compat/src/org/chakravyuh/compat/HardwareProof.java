package org.chakravyuh.compat;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import org.json.JSONArray;
import org.json.JSONObject;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.Signature;
import java.security.cert.Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

final class HardwareProof {
    static final String ALIAS = "compat-hardware-proof-v1";
    private static final String DOMAIN = "CHAKRAVYUH-ANDROID-HARDWARE-PREFLIGHT-v1\0";

    static String create(KeyStore store, String nonce, String tlsPin) throws Exception {
        byte[] challenge = new byte[32];
        for (int i = 0; i < challenge.length; i++) {
            challenge[i] = (byte) Integer.parseInt(nonce.substring(i * 2, i * 2 + 2), 16);
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
        generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(challenge).build());
        try {
            KeyPair key = generator.generateKeyPair();
            Certificate[] certificates = store.getCertificateChain(ALIAS);
            if (certificates == null || certificates.length < 2 || certificates.length > 8) {
                throw new IOException("Attestation chain unavailable");
            }
            JSONArray chain = new JSONArray();
            for (Certificate cert : certificates) {
                byte[] der = cert.getEncoded();
                if (der.length > 8192) throw new IOException("Attestation certificate exceeds limit");
                chain.put(Base64.getEncoder().encodeToString(der));
            }
            Signature signer = Signature.getInstance("SHA256withECDSA");
            signer.initSign(key.getPrivate());
            String body = "{\"nonce\":\"" + nonce + "\",\"tls_sha256\":\"" + tlsPin + "\"}";
            signer.update((DOMAIN + body).getBytes(StandardCharsets.US_ASCII));
            return new JSONObject().put("chain", chain).put("signature",
                    Base64.getEncoder().encodeToString(signer.sign())).toString();
        } finally {
            if (store.containsAlias(ALIAS)) store.deleteEntry(ALIAS);
        }
    }
}
