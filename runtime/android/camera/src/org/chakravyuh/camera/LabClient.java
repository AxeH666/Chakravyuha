package org.chakravyuh.camera;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Collections;
import java.util.TreeSet;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.X509TrustManager;

import org.json.JSONArray;
import org.json.JSONObject;

final class LabClient {
    private static final String ADMISSION = "CHAKRAVYUH-ANDROID-ENROLLMENT-PROOF-v1\0";
    private static final String UPLOAD = "CHAKRAVYUH-ANDROID-UPLOAD-PROOF-v1\0";
    private static final String PHOTO_PROOF = "CHAKRAVYUH-ANDROID-PHOTO-PROOF-v1\0";
    private static final String COMMAND = "CHAKRAVYUH-ANDROID-PHOTO-COMMAND-v1\0";
    private static final String CLAIM = "CHAKRAVYUH-ANDROID-PHOTO-CLAIM-v1\0";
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
    private PublicKey commandKey;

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
        return submitImage(collection, image, null);
    }

    String uploadPhoto(JSONObject command, byte[] image) throws Exception {
        return submitImage(collection, image, id(command.getString("request")));
    }

    String verifyOtherCollectionDenied(byte[] marker) throws Exception {
        try {
            submitImage(controlCollection, marker, null);
        } catch (UploadRefused refused) {
            return refused.attempt;
        }
        throw new IOException("Unexpected write to the other collection");
    }

    private String submitImage(String destination, byte[] image, String request) throws Exception {
        if (token == null || destination == null) {
            throw new IOException("Enrollment is required");
        }
        JSONObject challenge = post("upload-challenge", new JSONObject().put("token", token));
        String attempt = challenge.getString("nonce");
        decode64(attempt);
        if (!binding.equals(challenge.getString("binding_sha256"))) {
            throw new IOException("Enrollment binding changed");
        }
        JSONObject proof = new JSONObject().put("binding_sha256", binding).put("collection", destination)
                .put("image_sha256", hex(sha256(image))).put("nonce", attempt);
        if (request != null) proof.put("request", request);
        JSONObject body = new JSONObject().put("token", token).put("nonce", attempt)
                .put("collection", destination).put("image", hex(image)).put("signature", sign(UPLOAD, canonical(proof)));
        if (request != null) body.put("request", request);
        try {
            return post(request == null ? "upload" : "photo/upload", body)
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

    String armPhoto(String fingerprint) throws Exception {
        byte[] expected = decode64(fingerprint);
        JSONObject armed = phoneOperation("arm", "", "");
        byte[] encoded = decodeHex(armed.getString("command_key"), 182, 182);
        if (!MessageDigest.isEqual(expected, sha256(encoded))) throw new IOException("Photo signing key differs");
        commandKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(encoded));
        return id(armed.getString("session"));
    }

    JSONObject pollPhoto(String session) throws Exception {
        JSONObject result = phoneOperation("poll", id(session), "");
        if (result.isNull("command")) return null;
        JSONObject command = verified(result.getJSONObject("command"), COMMAND,
                "action", "binding_sha256", "expires_ns", "grant_revision", "operator", "request", "session");
        if (!"take_test_photo".equals(command.getString("action")) || !session.equals(command.getString("session"))
                || !binding.equals(command.getString("binding_sha256"))) {
            throw new IOException("Photo command target or action differs");
        }
        id(command.getString("request"));
        deadline(command, 13);
        return command;
    }

    long claimPhoto(String session, JSONObject command) throws Exception {
        deadline(command, 13);
        long started = android.os.SystemClock.elapsedRealtime();
        JSONObject claim = verified(phoneOperation("claim", session, command.getString("request")), CLAIM,
                "command_sha256", "expires_ns", "remaining_ms");
        String commandHash = hex(sha256(canonical(command).getBytes(StandardCharsets.US_ASCII)));
        if (!commandHash.equals(claim.getString("command_sha256"))) throw new IOException("Photo claim differs");
        long remaining = deadline(claim, 4);
        int issued = claim.getInt("remaining_ms");
        long cap = PhotoTiming.claimDeadline(started, android.os.SystemClock.elapsedRealtime(), issued, remaining);
        if (claim.getLong("expires_ns") > command.getLong("expires_ns") || cap < 0) {
            throw new IOException("Photo claim exceeded its authority");
        }
        return cap;
    }

    LivePhotoWatch watchPhoto(String session, JSONObject command, long deadline) throws Exception {
        JSONObject request = phonePayload("watch", id(session), id(command.getString("request")));
        return new LivePhotoWatch(connection("photo/watch", request), deadline);
    }

    void closePhoto(String session) throws Exception {
        try {
            phoneOperation("close", id(session), "");
        } finally {
            commandKey = null;
        }
    }

    private JSONObject phoneOperation(String operation, String session, String request) throws Exception {
        return post("photo/" + operation, phonePayload(operation, session, request));
    }

    private JSONObject phonePayload(String operation, String session, String request) throws Exception {
        if (token == null) throw new IOException("Enrollment required");
        JSONObject challenge = post("upload-challenge", new JSONObject().put("token", token));
        String attempt = challenge.getString("nonce");
        decode64(attempt);
        if (!binding.equals(challenge.getString("binding_sha256"))) throw new IOException("Enrollment binding changed");
        JSONObject proof = new JSONObject().put("binding_sha256", binding).put("nonce", attempt)
                .put("operation", operation).put("session", session).put("request", request);
        JSONObject body = new JSONObject().put("token", token).put("nonce", attempt)
                .put("signature", sign(PHOTO_PROOF, canonical(proof)));
        if (!session.isEmpty()) body.put("session", session);
        if (!request.isEmpty()) body.put("request", request);
        return body;
    }

    private static long deadline(JSONObject value, long maximumSeconds) throws Exception {
        if (!(value.get("expires_ns") instanceof Long)) throw new IOException("Invalid photo deadline");
        long remaining = value.getLong("expires_ns") / 1_000_000 - System.currentTimeMillis();
        if (remaining <= 0 || remaining > maximumSeconds * 1000) throw new IOException("Photo authority expired");
        return remaining;
    }

    private JSONObject verified(JSONObject envelope, String domain, String... fields) throws Exception {
        if (envelope.length() != 2 || commandKey == null) throw new IOException("Invalid signed photo envelope");
        JSONObject value = envelope.getJSONObject("value");
        if (value.length() != fields.length) throw new IOException("Invalid photo fields");
        for (String field : fields) if (!value.has(field)) throw new IOException("Missing photo field");
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initVerify(commandKey);
        signature.update((domain + canonical(value)).getBytes(StandardCharsets.US_ASCII));
        if (!signature.verify(decodeHex(envelope.getString("signature"), 16, 144))) {
            throw new IOException("Invalid photo signature");
        }
        return value;
    }

    private static String canonical(JSONObject value) throws Exception {
        TreeSet<String> names = new TreeSet<>();
        value.keys().forEachRemaining(names::add);
        StringBuilder text = new StringBuilder("{");
        for (String name : names) {
            if (text.length() > 1) text.append(',');
            text.append(JSONObject.quote(name)).append(':');
            Object item = value.get(name);
            if (item instanceof String && ((String) item).matches("[A-Za-z0-9_-]*")) {
                text.append(JSONObject.quote((String) item));
            } else if (item instanceof Integer || item instanceof Long) {
                text.append(item);
            } else {
                throw new IOException("Noncanonical photo field");
            }
        }
        return text.append('}').toString();
    }

    private static String id(String value) throws IOException {
        if (!value.matches("[0-9a-f]{32}")) throw new IOException("Invalid photo identifier");
        return value;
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

    private HttpsURLConnection connection(String endpoint, JSONObject data) throws Exception {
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
            return connection;
        } catch (Exception error) {
            connection.disconnect();
            throw error;
        }
    }

    private JSONObject post(String endpoint, JSONObject data) throws Exception {
        HttpsURLConnection connection = connection(endpoint, data);
        try {
            int response = connection.getResponseCode();
            if (response == 403 && endpoint.equals("upload")) throw new UploadRefused(null);
            if (response == 403 && endpoint.equals("photo/claim")) throw new PhotoClaimRefused();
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
        return decodeHex(text, 64, 64);
    }

    private static byte[] decodeHex(String text, int minimum, int maximum) throws IOException {
        if (text.length() < minimum || text.length() > maximum || text.length() % 2 != 0
                || !text.matches("[0-9a-f]+")) throw new IOException("Invalid hexadecimal value");
        byte[] bytes = new byte[text.length() / 2];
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

    static final class PhotoClaimRefused extends IOException {}

    static final class LivePhotoWatch implements AutoCloseable {
        private final HttpsURLConnection connection;
        private final Thread pump;
        private final long deadline;
        private volatile boolean open = true;
        private volatile long latest = Long.MIN_VALUE;

        LivePhotoWatch(HttpsURLConnection connection, long deadline) {
            this.connection = connection;
            this.deadline = deadline;
            pump = new Thread(this::read, "lab-photo-authority");
            pump.start();
        }

        private void read() {
            try {
                if (connection.getResponseCode() != 200) return;
                try (DataInputStream input = new DataInputStream(connection.getInputStream())) {
                    int previous = 4000;
                    while (open && android.os.SystemClock.elapsedRealtime() < deadline) {
                        int remaining = input.readInt();
                        if (remaining <= 0 || remaining > previous) return;
                        latest = deadline - remaining;
                        previous = remaining;
                    }
                }
            } catch (IOException lost) {
                // EOF and transport failure invalidate the camera guard.
            } finally {
                open = false;
                connection.disconnect();
            }
        }

        boolean active() {
            long now = android.os.SystemClock.elapsedRealtime();
            return open && PhotoTiming.pulseFresh(now, deadline, latest);
        }

        boolean pending() {
            return open && android.os.SystemClock.elapsedRealtime() < deadline;
        }

        @Override
        public void close() {
            open = false;
            connection.disconnect();
            pump.interrupt();
        }
    }
}
