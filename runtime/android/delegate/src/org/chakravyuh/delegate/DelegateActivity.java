package org.chakravyuh.delegate;

import android.app.Activity;
import android.app.admin.DevicePolicyManager;
import android.content.SharedPreferences;
import android.content.pm.PackageManager;
import android.os.Bundle;
import android.os.SystemClock;
import android.os.UserManager;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Collections;
import java.util.TreeSet;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

import org.json.JSONArray;
import org.json.JSONObject;

public final class DelegateActivity extends Activity {
    private static final String CAMERA = "org.chakravyuh.camera";
    private static final String ALIAS = "chakravyuh-owned-work-profile-writer";
    private static final String DISPATCH = "CHAKRAVYUH-ANDROID-PACKAGE-DISPATCH-v1\0";
    private static final String WRITER = "CHAKRAVYUH-ANDROID-PACKAGE-WRITER-v1\0";
    private static final String HEX = "0123456789abcdef";
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private TextView status;
    private String nonce;
    private long started, initialWall;
    private volatile boolean foreground;

    @Override
    protected void onCreate(Bundle savedState) {
        super.onCreate(savedState);
        ScrollView scroll = new ScrollView(this);
        LinearLayout main = new LinearLayout(this);
        main.setPadding(24, 24, 24, 24);
        main.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(main);
        setContentView(scroll);
        EditText authority = input(main, "Owner-provisioned authority JSON");
        EditText dispatch = input(main, "Signed broker dispatch JSON");
        status = new TextView(this);
        status.setTextIsSelectable(true);
        status.setText("Requires the approved work profile and Package access delegation.");
        main.addView(status);
        button(main, "Prepare writer challenge", () -> {
            String text = authority.getText().toString();
            return () -> challenge(text);
        });
        button(main, "Execute approved action", () -> {
            String text = dispatch.getText().toString();
            return () -> execute(text);
        });
        button(main, "Read last signed receipt", () -> () ->
                getPreferences(MODE_PRIVATE).getString("receipt", "No signed receipt available"));
    }

    private EditText input(LinearLayout view, String hint) {
        EditText result = new EditText(this);
        result.setHint(hint);
        result.setMaxLines(4);
        view.addView(result);
        return result;
    }

    private void button(LinearLayout view, String label, java.util.function.Supplier<Task> task) {
        Button button = new Button(this);
        button.setText(label);
        button.setOnClickListener(clicked -> {
            button.setEnabled(false);
            // Copy settings from the UI thread before processing on the single writer.
            Task prepared = task.get();
            worker.execute(() -> {
                String result;
                try {
                    result = prepared.run();
                } catch (Exception error) {
                    result = "Writer refused or effect unconfirmed (" + error.getClass().getSimpleName() + ")";
                }
                String message = result;
                runOnUiThread(() -> {
                    button.setEnabled(true);
                    status.setText(message);
                });
            });
        });
        view.addView(button);
    }

    private DevicePolicyManager policy() {
        DevicePolicyManager dpm = getSystemService(DevicePolicyManager.class);
        UserManager users = getSystemService(UserManager.class);
        if (dpm == null || users == null || !users.isManagedProfile() || dpm.isDeviceOwnerApp(getPackageName())
                || dpm.isProfileOwnerApp(getPackageName())
                || !dpm.getDelegatedScopes(null, getPackageName()).equals(
                        Collections.singletonList(DevicePolicyManager.DELEGATION_PACKAGE_ACCESS))) {
            throw new SecurityException("Only a package-delegated work profile is eligible");
        }
        return dpm;
    }

    private String challenge(String authorityText) throws Exception {
        policy();
        JSONObject authority = bounded(authorityText, "broker", "binding_sha256", "profile_id",
                "revision", "signer_sha256");
        decode(authority.getString("broker"), 64);
        decode(authority.getString("binding_sha256"), 64);
        decode(authority.getString("profile_id"), 32);
        decode(authority.getString("signer_sha256"), 64);
        if (authority.getLong("revision") <= 0) throw new SecurityException("Invalid enrollment revision");
        installedSigner(authority.getString("signer_sha256"));
        SharedPreferences prefs = getPreferences(MODE_PRIVATE);
        String existing = prefs.getString("authority", null);
        String stable = canonical(authority);
        if (existing != null && !existing.equals(stable)) {
            throw new SecurityException("Writer enrollment is already pinned");
        }
        if (!prefs.edit().putString("authority", stable).commit()) throw new SecurityException("Policy not durable");
        KeyStore store = keystore();
        if (!store.containsAlias(ALIAS)) {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore");
            generator.initialize(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                    .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                    .setDigests(KeyProperties.DIGEST_SHA256).build());
            generator.generateKeyPair();
        }
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        nonce = hex(random);
        started = SystemClock.elapsedRealtime();
        initialWall = System.currentTimeMillis();
        return new JSONObject().put("writer_nonce", nonce)
                .put("writer_key", hex(store.getCertificate(ALIAS).getPublicKey().getEncoded())).toString();
    }

    private String execute(String ticketText) throws Exception {
        DevicePolicyManager manager = policy();
        SharedPreferences prefs = getPreferences(MODE_PRIVATE);
        JSONObject authority = new JSONObject(prefs.getString("authority", ""));
        JSONObject envelope = bounded(ticketText, "signature", "value");
        JSONObject ticket = bounded(envelope.getJSONObject("value").toString(), "request_id", "action",
                "binding_sha256", "writer_nonce", "issued_ns", "expires_ns", "package", "signer_sha256",
                "profile_id", "revision");
        PublicKey broker = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(
                decode("302a300506032b6570032100" + authority.getString("broker"), 88)));
        Signature verifier = Signature.getInstance("Ed25519");
        verifier.initVerify(broker);
        verifier.update((DISPATCH + canonical(ticket)).getBytes(StandardCharsets.US_ASCII));
        if (!verifier.verify(decode(envelope.getString("signature"), 128))) {
            throw new SecurityException("Unknown broker signature");
        }
        if (nonce == null || !nonce.equals(ticket.getString("writer_nonce"))
                || !CAMERA.equals(ticket.getString("package"))
                || !authority.getString("binding_sha256").equals(ticket.getString("binding_sha256"))
                || !authority.getString("signer_sha256").equals(ticket.getString("signer_sha256"))
                || !authority.getString("profile_id").equals(ticket.getString("profile_id"))
                || authority.getLong("revision") != ticket.getLong("revision")) {
            throw new SecurityException("Wrong writer challenge or package binding");
        }
        String action = ticket.getString("action");
        boolean suspend = "suspend_test_package".equals(action);
        if (!suspend && !"restore_test_package".equals(action)) throw new SecurityException("Action outside policy");
        String request = ticket.getString("request_id");
        decode(request, 64);
        verifyTime(ticket);
        installedSigner(ticket.getString("signer_sha256"));
        if (getPackageManager().isPackageSuspended(CAMERA) == suspend) {
            throw new SecurityException("Native precondition changed");
        }
        if (prefs.contains(request) || !prefs.edit().putString(request, "claimed").commit()) {
            throw new SecurityException("Android action already claimed or storage failed");
        }
        nonce = null;
        verifyTime(ticket);
        String[] failures = manager.setPackagesSuspended(null, new String[]{CAMERA}, suspend);
        installedSigner(ticket.getString("signer_sha256"));
        JSONObject receipt = new JSONObject().put("request_id", request)
                .put("writer_nonce", ticket.getString("writer_nonce")).put("suspended", suspend)
                .put("failed_packages", new JSONArray(Arrays.asList(failures)))
                .put("completed_ns", System.currentTimeMillis() * 1_000_000L);
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign((PrivateKey) keystore().getKey(ALIAS, null));
        signer.update((WRITER + canonical(receipt)).getBytes(StandardCharsets.US_ASCII));
        String signed = new JSONObject().put("value", receipt).put("signature", hex(signer.sign())).toString();
        if (!prefs.edit().putString("receipt", signed).putString(request, "recorded").commit()) {
            throw new SecurityException("Native action receipt not durable");
        }
        return signed;
    }

    private void verifyTime(JSONObject ticket) throws Exception {
        long issued = ticket.getLong("issued_ns"), expires = ticket.getLong("expires_ns");
        long elapsed = SystemClock.elapsedRealtime() - started;
        long wall = System.currentTimeMillis();
        long wallElapsed = wall - initialWall;
        if (!foreground || issued <= 0 || expires <= issued || expires - issued > 20_000_000_000L
                || elapsed < 0 || elapsed >= (expires - issued) / 1_000_000L
                || Math.abs(wallElapsed - elapsed) > 100
                || wall * 1_000_000L < issued || wall * 1_000_000L >= expires) {
            throw new SecurityException("Writer authority elapsed or clock changed");
        }
    }

    @Override
    protected void onResume() {
        super.onResume();
        foreground = true;
    }

    @Override
    protected void onPause() {
        foreground = false;
        super.onPause();
    }

    @Override
    protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }

    private void installedSigner(String expected) throws Exception {
        android.content.pm.Signature[] signers = getPackageManager()
                .getPackageInfo(CAMERA, PackageManager.GET_SIGNING_CERTIFICATES).signingInfo.getApkContentsSigners();
        if (signers.length != 1 || !MessageDigest.isEqual(decode(expected, 64),
                MessageDigest.getInstance("SHA-256").digest(signers[0].toByteArray()))) {
            throw new SecurityException("Installed camera signer differs");
        }
    }

    private static JSONObject bounded(String text, String... keys) throws Exception {
        if (text.length() > 2048) throw new SecurityException("Oversized Android binding");
        JSONObject object = new JSONObject(text);
        if (object.length() != keys.length) throw new SecurityException("Unexpected fields");
        for (String key : keys) if (!object.has(key)) throw new SecurityException("Missing field");
        return object;
    }

    private static String canonical(JSONObject object) throws Exception {
        TreeSet<String> keys = new TreeSet<>();
        object.keys().forEachRemaining(keys::add);
        StringBuilder result = new StringBuilder("{");
        for (String key : keys) {
            if (result.length() > 1) result.append(',');
            result.append(JSONObject.quote(key)).append(':');
            Object value = object.get(key);
            if (value instanceof String && ((String) value).matches("[A-Za-z0-9_.-]*")) {
                result.append(JSONObject.quote((String) value));
            } else if (value instanceof Integer || value instanceof Long || value instanceof Boolean
                    || value instanceof JSONArray) {
                result.append(value);
            } else {
                throw new SecurityException("Unsupported signed field");
            }
        }
        return result.append('}').toString();
    }

    private static KeyStore keystore() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }

    private static byte[] decode(String text, int length) {
        if (text.length() != length || !text.matches("[0-9a-f]+")) throw new SecurityException("Invalid encoding");
        byte[] data = new byte[length / 2];
        for (int index = 0; index < data.length; index++) {
            data[index] = (byte) Integer.parseInt(text.substring(index * 2, index * 2 + 2), 16);
        }
        return data;
    }

    private static String hex(byte[] bytes) {
        StringBuilder result = new StringBuilder(bytes.length * 2);
        for (byte value : bytes) result.append(HEX.charAt((value & 255) >>> 4)).append(HEX.charAt(value & 15));
        return result.toString();
    }

    private interface Task { String run() throws Exception; }
}
