package org.chakravyuh.compat;

import java.io.BufferedInputStream;
import java.io.Closeable;
import java.io.IOException;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Consumer;
import javax.net.ssl.SSLSocket;

/** Finite connection ownership for a policy channel and the two enrolled clients. */
final class FileConnections implements Closeable {
    private final ThreadPoolExecutor workers = new ThreadPoolExecutor(3, 3, 0, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(2));
    private final Set<SSLSocket> peers = new HashSet<>();
    private final FileDemoTrust trust;
    private final Probe probe;
    private final FileDemo demo;
    private final Consumer<String> observed;
    private final FileDemo.Live live;
    private boolean closed;

    FileConnections(FileDemoTrust trust, Probe probe, FileDemo demo, Consumer<String> observed, FileDemo.Live live) {
        this.trust = trust;
        this.probe = probe;
        this.demo = demo;
        this.observed = observed;
        this.live = live;
    }

    synchronized void accept(SSLSocket socket) throws IOException {
        if (closed || peers.size() >= 5) { socket.close(); return; }
        peers.add(socket);
        try {
            workers.execute(() -> handle(socket));
        } catch (java.util.concurrent.RejectedExecutionException capacity) {
            peers.remove(socket);
            socket.close();
        }
    }

    private void handle(SSLSocket socket) {
        try (SSLSocket owned = socket) {
            live.check();
            owned.setSoTimeout(2500);
            owned.startHandshake();
            String client = trust == null ? "anonymous" : trust.client(owned.getSession());
            if ("policy-authority".equals(client)) owned.setSoTimeout(300);
            live.check();
            probe.handle(new BufferedInputStream(owned.getInputStream()), owned.getOutputStream(), observed, demo, client);
        } catch (IOException | java.security.cert.CertificateException deniedOrClosed) {
            // A TLS refusal, stalled client or retired owner session releases only
            // this owned connection. No response status is invented for a timeout.
        } finally {
            synchronized (this) { peers.remove(socket); }
        }
    }

    @Override public synchronized void close() {
        closed = true;
        for (SSLSocket socket : peers) {
            try { socket.close(); } catch (IOException ignored) { }
        }
        workers.shutdownNow();
    }
}
