package org.chakravyuh.compat;

import android.app.Activity;
import android.content.Context;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import java.io.Closeable;
import java.io.IOException;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.spec.ECGenParameterSpec;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManager;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import java.nio.file.Path;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

public final class MainActivity extends Activity {
    private enum Mode { WIFI, HARDWARE, FILE, DEMO }
    private static final String KEY = "compat-tls-p256-v1";
    private static final long WINDOW_MS = 300_000;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private volatile int generation;
    private SSLServerSocket server;
    private SSLSocket peer;
    private FileConnections connections;
    private TextView details, laptop, iphone;
    private String pairingCode;
    private Button reveal;
    private ConnectivityManager networkManager;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        networkManager = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
        ScrollView scroll = new ScrollView(this);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setPadding(32, 64, 32, 40);
        scroll.addView(layout);
        setContentView(scroll);
        details = label(layout, "Connect to your private Wi-Fi. Start a five-minute foreground check.");
        button(layout, "Start file demo", () -> startCheck(Mode.DEMO));
        button(layout, "Start check", () -> startCheck(Mode.WIFI));
        button(layout, "Check hardware identity once", () -> startCheck(Mode.HARDWARE));
        button(layout, "Prepare private test file", () -> startCheck(Mode.FILE));
        reveal = button(layout, "Show private laptop code", () -> {
            if (pairingCode != null) reveal.setText("Enter on laptop only: " + pairingCode);
        });
        reveal.setEnabled(false);
        laptop = label(layout, "");
        iphone = label(layout, "");
        button(layout, "Stop check", () -> stopCheck("Stopped."));
    }

    private TextView label(LinearLayout layout, String caption) {
        TextView view = new TextView(this);
        view.setText(caption);
        view.setTextSize(17);
        layout.addView(view);
        return view;
    }

    private Button button(LinearLayout layout, String caption, Runnable action) {
        Button view = new Button(this);
        view.setAllCaps(false);
        view.setText(caption);
        view.setOnClickListener(v -> action.run());
        layout.addView(view);
        return view;
    }

    private void startCheck(Mode mode) {
        stopCheck("Opening the private Wi-Fi listener…");
        int run = generation;
        Network network = networkManager.getActiveNetwork();
        NetworkCapabilities caps = networkManager.getNetworkCapabilities(network);
        LinkProperties properties = networkManager.getLinkProperties(network);
        if (network == null || caps == null || properties == null
                || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)
                || !caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)) {
            details.setText("An active private Wi-Fi connection is required.");
            return;
        }
        for (LinkAddress link : properties.getLinkAddresses()) {
            InetAddress address = link.getAddress();
            if (address instanceof Inet4Address && address.isSiteLocalAddress()) {
                getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
                long expires = SystemClock.elapsedRealtime() + WINDOW_MS;
                worker.execute(() -> serve(run, network, address, expires, mode));
                watch(run, network, expires);
                return;
            }
        }
        details.setText("This Wi-Fi has no supported private IPv4 address.");
    }

    private void watch(int run, Network network, long expires) {
        if (generation != run) return;
        if (!network.equals(networkManager.getActiveNetwork()) || SystemClock.elapsedRealtime() >= expires) {
            stopCheck("Wi-Fi changed or the five-minute check expired.");
        } else {
            ui.postDelayed(() -> watch(run, network, expires), 500);
        }
    }

    private void serve(int run, Network network, InetAddress address, long expires, Mode mode) {
        try {
            KeyStore keys = KeyStore.getInstance("AndroidKeyStore");
            keys.load(null);
            if (!keys.containsAlias(KEY)) {
                KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", "AndroidKeyStore");
                generator.initialize(new KeyGenParameterSpec.Builder(KEY, KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                        .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                        // Conscrypt supplies the TLS transcript digest to the keystore signer.
                        .setDigests(KeyProperties.DIGEST_NONE, KeyProperties.DIGEST_SHA256).build());
                generator.generateKeyPair();
            }
            String pin = Probe.hex(MessageDigest.getInstance("SHA-256").digest(keys.getCertificate(KEY).getEncoded()));
            // A killed process may have left the temporary proof key. Only our
            // diagnostic alias is eligible for removal, never the TLS key.
            if (keys.containsAlias(HardwareProof.ALIAS)) keys.deleteEntry(HardwareProof.ALIAS);
            requireLive(run, network, expires);
            Path directory = getNoBackupFilesDir().toPath();
            FileDemoTrust config = null;
            if (mode == Mode.DEMO) {
                try (java.io.InputStream in = getAssets().open("demo.properties")) {
                    config = new FileDemoTrust(in);
                }
                if (!config.tls.equals(pin) || !config.installation.equals(InstallationProof.keyDigest(keys))
                        || !config.file.equals(FixtureFile.commitment(directory))) {
                    throw new IOException("Installation or file does not match this demo");
                }
            }
            FileDemo demo = config == null ? null : new FileDemo(config, directory,
                    () -> requireLive(run, network, expires), SystemClock::elapsedRealtime);
            String commitment = mode == Mode.FILE ? FixtureFile.prepare(directory) : config == null ? null : config.file;
            Probe.IdentityCheck action = null;
            if (mode != Mode.WIFI) {
                action = nonce -> {
                    requireLive(run, network, expires);
                    String proof = mode == Mode.FILE || mode == Mode.DEMO
                            ? InstallationProof.create(keys, directory, nonce, pin, commitment)
                            : HardwareProof.create(keys, nonce, pin);
                    requireLive(run, network, expires);
                    return proof;
                };
            }
            Probe probe = new Probe(pin, action, mode == Mode.FILE);
            ListenerKey listenerKey = new ListenerKey((PrivateKey) keys.getKey(KEY, null),
                    (X509Certificate) keys.getCertificate(KEY));
            SSLContext tls = SSLContext.getInstance("TLS");
            tls.init(new KeyManager[]{listenerKey}, config == null ? null : new javax.net.ssl.TrustManager[]{config}, null);
            try (SSLServerSocket listener = (SSLServerSocket) tls.getServerSocketFactory().createServerSocket()) {
                listener.setEnabledProtocols(new String[]{"TLSv1.3", "TLSv1.2"});
                if (config != null) listener.setWantClientAuth(true);
                listener.setReuseAddress(true);
                synchronized (this) {
                    if (generation != run) return;
                    listener.bind(new InetSocketAddress(address, Probe.PORT), 4);
                    server = listener;
                }
                post(run, () -> {
                    details.setText("Private Wi-Fi address: " + address.getHostAddress()
                            + "\nPort: 45443\nTLS certificate SHA-256:\n" + pin
                            + (commitment == null ? "" : "\nPrivate file: 4096 bytes\nSHA-256: " + commitment));
                    pairingCode = mode == Mode.DEMO ? null : probe.token;
                    reveal.setEnabled(pairingCode != null);
                });
                if (config != null && config.authorizer != null) {
                    synchronized (this) {
                        if (generation != run) return;
                        connections = new FileConnections(config, probe, demo,
                                msg -> post(run, () -> laptop.setText(msg)), () -> requireLive(run, network, expires));
                    }
                }
                while (generation == run && network.equals(networkManager.getActiveNetwork())
                        && SystemClock.elapsedRealtime() < expires) {
                    if (config != null && config.authorizer != null) {
                        SSLSocket client = (SSLSocket) listener.accept();
                        synchronized (this) {
                            if (generation != run || connections == null) client.close();
                            else connections.accept(client);
                        }
                        continue;
                    }
                    try (SSLSocket client = (SSLSocket) listener.accept()) {
                        synchronized (this) {
                            if (generation != run) return;
                            peer = client;
                        }
                        client.setSoTimeout(2500);
                        client.startHandshake();
                        String caller = config == null ? "anonymous" : config.client(client.getSession());
                        probe.handle(new java.io.BufferedInputStream(client.getInputStream()), client.getOutputStream(),
                                msg -> post(run, () -> (msg.startsWith("Lookup") ? iphone : laptop).setText(msg)), demo, caller);
                    } catch (IOException failedPeer) {
                        if (listener.isClosed()) break;
                    } finally {
                        synchronized (this) { peer = null; }
                    }
                }
            }
        } catch (Exception failure) {
            String reason = failure instanceof java.net.BindException ? "Port 45443 is already in use. Stop the check and report this result."
                    : "Could not start: " + failure.getClass().getSimpleName();
            post(run, () -> stopCheck(reason));
        }
    }

    private void requireLive(int run, Network network, long expires) throws IOException {
        if (generation != run || !network.equals(networkManager.getActiveNetwork())
                || SystemClock.elapsedRealtime() >= expires) {
            throw new IOException("Identity check is no longer active");
        }
    }

    private void post(int run, Runnable update) {
        ui.post(() -> { if (run == generation) update.run(); });
    }

    private static void close(Closeable resource) {
        if (resource != null) try { resource.close(); } catch (IOException ignored) { }
    }

    private synchronized void stopCheck(String message) {
        generation++;
        getWindow().clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        ui.removeCallbacksAndMessages(null);
        close(server);
        close(peer);
        close(connections);
        connections = null;
        server = null;
        peer = null;
        pairingCode = null;
        details.setText(message);
        laptop.setText("");
        iphone.setText("");
        reveal.setEnabled(false);
        reveal.setText("Show private laptop code");
    }

    @Override protected void onPause() {
        stopCheck("Stopped. Start a new check when ready.");
        super.onPause();
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        super.onDestroy();
    }
}
