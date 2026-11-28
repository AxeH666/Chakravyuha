package org.chakravyuh.camera;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.util.Collections;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509TrustManager;

import org.json.JSONArray;
import org.json.JSONObject;

final class LabClient {
    private static final String ADMISSION = "CHAKRAVYUH-ANDROID-ENROLLMENT-PROOF-v1\0";
    private static final String UPLOAD = "CHAKRAVYUH-ANDROID-UPLOAD-PROOF-v1\0";
    private static final Pattern PRIVATE_HOST = Pattern.compile(
            "(10|192\\.168|172\\.(1[6-9]|2[0-9]|3[01]))(\\.[0-9]{1,3}){2,3}");
    private static final String HEX = "0123456789abcdef";
    private static final String ALIAS_PREFIX = "chakravyuh-lab-";

    private final URL address;
    private final SSLContext tls;
    private final KeyStore keyStore;
    private String alias;
    private String nonce;
    private String binding;
    private String token;
    private String collection;
    private String controlCollection;

    LabClient(String origin, String fingerprint) throws Exception {
        address = new URL(origin);
        if (!"https".equals(address.getProtocol())
                || !PRIVATE_HOST.matcher(address.getHost()).matches()
                || address.getHost().split("\\.").length != 4
                || !"".equals(address.getFile()) || address.getUserInfo() != null || address.getRef() != null) {
            throw new IOException("Exact private HTTPS address required");
        }
        for (String part : address.getHost().split("\\.")) {
            int value = Integer.parseInt(part);
            if (value > 255 || !Integer.toString(value).equals(part)) {
                throw new IOException("Canonical private IPv4 address required");
            }
        }
        final byte[] trusted = decode64(fingerprint);
        tls = SSLContext.getInstance("TLS");
        tls.init(null, new X509TrustManager[] {new X509TrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String type) throws CertificateException {
                throw new CertificateException("Client certificate not supported");
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String type) throws CertificateException {
                if (chain == null || chain.length != 1) {
                    throw new CertificateException("Unexpected lab certificate chain");
                }
                chain[0].checkValidity();
                try {
                    if (!MessageDigest.isEqual(trusted, sha256(chain[0].getEncoded()))) {
                        throw new CertificateException("Lab certificate pin mismatch");
                    }
                } catch (java.security.NoSuchAlgorithmException error) {
                    throw new CertificateException(error);
                }
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        }}, new SecureRandom());
        keyStore = KeyStore.getInstance("AndroidKeyStore");
        keyStore.load(null);
    }

    JSONObject prepare() throws Exception {
        if (alias != null) keyStore.deleteEntry(alias);
        token = null;
        JSONObject challenge = post("challenge", new JSONObject());
        nonce = challenge.getString("nonce");
        decode64(nonce);
        binding = challenge.getString("binding_sha256");
        decode64(binding);
        alias = ALIAS_PREFIX + nonce;
        KeyPairGenerator keygen = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
        keygen.initialize(new KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setAttestationChallenge(decode64(nonce))
                .build());
        byte[] key = keygen.generateKeyPair().getPublic().getEncoded();
        return new JSONObject().put("nonce", nonce)
                .put("expires_ns", Long.toString(challenge.getLong("expires_ns")))
                .put("key_sha256", hex(sha256(key)));
    }

    void admit() throws Exception {
        JSONArray chain = new JSONArray();
        for (java.security.cert.Certificate certificate : keyStore.getCertificateChain(alias)) {
            chain.put(hex(certificate.getEncoded()));
        }
        String body = "{\"binding_sha256\":\"" + binding + "\",\"nonce\":\"" + nonce + "\"}";
        JSONObject receipt = post("admit", new JSONObject().put("nonce", nonce).put("chain", chain)
                .put("signature", sign(ADMISSION, body)));
        collection = receipt.getString("collection");
        controlCollection = receipt.getString("control_collection");
        if (!collection.matches("[0-9a-f]{32}") || !controlCollection.matches("[0-9a-f]{32}")
                || collection.equals(controlCollection)) {
            throw new IOException("Unexpected lab collections");
        }
        token = receipt.getString("token");
        decode64(token);
    }

    String upload(byte[] image) throws Exception {
        return submitImage(collection, image);
    }

    String verifyOtherCollectionDenied(byte[] marker) throws Exception {
        try {
            submitImage(controlCollection, marker);
        } catch (UploadRefused refused) {
            return refused.attempt;
        }
        throw new IOException("Unexpected write to the other collection");
    }

    private String submitImage(String destination, byte[] image) throws Exception {
        if (token == null || destination == null) {
            throw new IOException("Enrollment is required");
        }
        JSONObject challenge = post("upload-challenge", new JSONObject().put("token", token));
        String attempt = challenge.getString("nonce");
        decode64(attempt);
        if (!binding.equals(challenge.getString("binding_sha256"))) {
            throw new IOException("Enrollment binding changed");
        }
        String body = "{\"binding_sha256\":\"" + binding + "\",\"collection\":\"" + destination
                + "\",\"image_sha256\":\"" + hex(sha256(image)) + "\",\"nonce\":\"" + attempt + "\"}";
        try {
            return post("upload", new JSONObject().put("token", token).put("nonce", attempt)
                    .put("collection", destination).put("image", hex(image)).put("signature", sign(UPLOAD, body)))
                    .getString("image_sha256");
        } catch (UploadRefused refused) {
            throw new UploadRefused(attempt);
        }
    }

    void clear() throws Exception {
        token = null;
        clearLabKeys();
        alias = null;
    }

    static void clearLabKeys() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        for (String item : Collections.list(store.aliases())) {
            if (item.startsWith(ALIAS_PREFIX) && item.substring(ALIAS_PREFIX.length()).matches("[0-9a-f]{64}")) {
                store.deleteEntry(item);
            }
        }
    }

    private JSONObject post(String endpoint, JSONObject data) throws Exception {
        URL url = new URL(address, "/android/v1/" + endpoint);
        HttpsURLConnection connection = (HttpsURLConnection) url.openConnection();
        try {
            connection.setSSLSocketFactory(tls.getSocketFactory());
            connection.setInstanceFollowRedirects(false);
            connection.setConnectTimeout(5000);
            connection.setReadTimeout(16000);
            connection.setRequestMethod("POST");
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json");
            byte[] body = data.toString().getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(body.length);
            try (var out = connection.getOutputStream()) {
                out.write(body);
            }
            int response = connection.getResponseCode();
            if (response == 403 && endpoint.equals("upload")) throw new UploadRefused(null);
            if (response != 200) throw new IOException("Request refused");
            try (var input = connection.getInputStream()) {
                ByteArrayOutputStream result = new ByteArrayOutputStream();
                byte[] chunk = new byte[1024];
                for (int size; (size = input.read(chunk)) != -1; ) {
                    if (result.size() + size > 8192) throw new IOException("Response exceeds lab bounds");
                    result.write(chunk, 0, size);
                }
                return new JSONObject(new String(result.toByteArray(), StandardCharsets.UTF_8));
            }
        } finally {
            connection.disconnect();
        }
    }

    private String sign(String domain, String body) throws Exception {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign((PrivateKey) keyStore.getKey(alias, null));
        signature.update((domain + body).getBytes(StandardCharsets.US_ASCII));
        return hex(signature.sign());
    }

    private static byte[] sha256(byte[] value) throws java.security.NoSuchAlgorithmException {
        return MessageDigest.getInstance("SHA-256").digest(value);
    }

    private static String hex(byte[] bytes) {
        StringBuilder text = new StringBuilder(bytes.length * 2);
        for (byte element : bytes) {
            text.append(HEX.charAt((element & 255) >>> 4)).append(HEX.charAt(element & 15));
        }
        return text.toString();
    }

    private static byte[] decode64(String text) throws IOException {
        if (!text.matches("[0-9a-f]{64}")) throw new IOException("Expected a 32-byte hexadecimal value");
        byte[] bytes = new byte[32];
        for (int index = 0; index < bytes.length; index++) {
            bytes[index] = (byte) ((HEX.indexOf(text.charAt(2 * index)) << 4)
                    | HEX.indexOf(text.charAt(2 * index + 1)));
        }
        return bytes;
    }

    private static final class UploadRefused extends IOException {
        final String attempt;

        UploadRefused(String attempt) {
            this.attempt = attempt;
        }
    }
}
