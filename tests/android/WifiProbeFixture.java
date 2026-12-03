package org.chakravyuh.compat;

import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import java.security.MessageDigest;
import javax.net.ssl.KeyManager;
import java.security.PrivateKey;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

// Disposable JVM integration fixture, loopback only. Android KeyStore requires the physical run.
public final class WifiProbeFixture {
    public static void main(String[] args) throws Exception {
        char[] password = "fixture-only".toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (FileInputStream file = new FileInputStream(args[0])) { keys.load(file, password); }
        ListenerKey listenerKey = new ListenerKey((PrivateKey) keys.getKey("test", password),
                (X509Certificate) keys.getCertificate("test"));
        SSLContext tls = SSLContext.getInstance("TLS");
        FileDemoTrust config = null;
        if (args.length == 4 && "demo".equals(args[1])) {
            try (FileInputStream in = new FileInputStream(args[2])) { config = new FileDemoTrust(in); }
        }
        FileDemo demo = config == null ? null : new FileDemo(config, java.nio.file.Path.of(args[3]),
                () -> {}, () -> System.nanoTime() / 1_000_000);
        tls.init(new KeyManager[]{listenerKey}, config == null ? null : new javax.net.ssl.TrustManager[]{config}, null);
        String pin = Probe.hex(MessageDigest.getInstance("SHA-256").digest(keys.getCertificate("test").getEncoded()));
        Probe probe = new Probe(pin, args.length > 1 ? nonce -> "{\"fixture_nonce\":\"" + nonce + "\"}" : null, args.length > 1 && "file".equals(args[1]));
        try (SSLServerSocket listener = (SSLServerSocket) tls.getServerSocketFactory()
                .createServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            if (config != null) listener.setWantClientAuth(true);
            System.out.println(listener.getLocalPort() + " " + pin + " " + probe.token);
            FileConnections connections = new FileConnections(config, probe, demo, message -> {}, () -> {});
            while (true) {
                if (config != null && config.authorizer != null) {
                    connections.accept((SSLSocket) listener.accept());
                    continue;
                }
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(1500);
                    socket.startHandshake();
                    String caller = config == null ? "anonymous" : config.client(socket.getSession());
                    probe.handle(new BufferedInputStream(socket.getInputStream()), socket.getOutputStream(), message -> {}, demo, caller);
                } catch (java.io.IOException closed) { }
            }
        }
    }
}
