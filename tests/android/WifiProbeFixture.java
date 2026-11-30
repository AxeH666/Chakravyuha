package org.chakravyuh.compat;

import java.io.BufferedInputStream;
import java.io.FileInputStream;
import java.net.InetAddress;
import java.security.KeyStore;
import java.security.MessageDigest;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocket;
import javax.net.ssl.SSLSocket;

// Disposable JVM integration fixture, loopback only. Android KeyStore requires the physical run.
public final class WifiProbeFixture {
    public static void main(String[] args) throws Exception {
        char[] password = "fixture-only".toCharArray();
        KeyStore keys = KeyStore.getInstance("PKCS12");
        try (FileInputStream file = new FileInputStream(args[0])) { keys.load(file, password); }
        KeyManagerFactory managers = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        managers.init(keys, password);
        SSLContext tls = SSLContext.getInstance("TLS");
        tls.init(managers.getKeyManagers(), null, null);
        String pin = Probe.hex(MessageDigest.getInstance("SHA-256").digest(keys.getCertificate("test").getEncoded()));
        Probe probe = new Probe(pin, args.length > 1 ? nonce -> "{\"fixture_nonce\":\"" + nonce + "\"}" : null);
        try (SSLServerSocket listener = (SSLServerSocket) tls.getServerSocketFactory()
                .createServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))) {
            System.out.println(listener.getLocalPort() + " " + pin + " " + probe.token);
            while (true) {
                try (SSLSocket socket = (SSLSocket) listener.accept()) {
                    socket.setSoTimeout(1500);
                    probe.handle(new BufferedInputStream(socket.getInputStream()), socket.getOutputStream(), message -> {});
                } catch (java.io.IOException closed) { }
            }
        }
    }
}
