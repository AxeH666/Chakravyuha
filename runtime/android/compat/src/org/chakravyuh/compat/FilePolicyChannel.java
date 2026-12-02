package org.chakravyuh.compat;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.Signature;
import java.util.Base64;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/** A bounded authenticated policy channel. Every read still needs a fresh signature. */
final class FilePolicyChannel {
    private static final String DOMAIN = "CHAKRAVYUH-ANDROID-FILE-POLICY-READ-v1\0";
    private static final String PULSE = "CHAKRAVYUH-ANDROID-FILE-POLICY-PULSE-v1\0";
    private final FileDemoTrust trust;
    private final String session;
    private final LongSupplier elapsed;
    private final ArrayBlockingQueue<Request> pending = new ArrayBlockingQueue<>(2);
    private String active;
    private long iphoneRevision;
    private String issuerEpoch = "";
    private long lastProof = Long.MIN_VALUE;

    static final class Decision {
        final String channel, client, grant;
        final long revision, started;
        final boolean allowed;
        Decision(String channel, String client, long revision, long started, boolean allowed, String grant) {
            this.channel = channel;
            this.client = client;
            this.revision = revision;
            this.started = started;
            this.allowed = allowed;
            this.grant = grant;
        }
    }

    private static final class Request {
        final String id = Probe.randomHex(16), nonce = Probe.randomHex(32);
        final String client, path;
        final long started;
        final CompletableFuture<Decision> result = new CompletableFuture<>();
        Request(String client, String path, long started) {
            this.client = client;
            this.path = path;
            this.started = started;
        }
    }

    FilePolicyChannel(FileDemoTrust trust, String session, LongSupplier elapsed) {
        this.trust = trust;
        this.session = session;
        this.elapsed = elapsed;
    }

    synchronized boolean live(Decision decision) {
        long age = elapsed.getAsLong() - decision.started;
        return decision.allowed && active != null && active.equals(decision.channel)
                && age >= 0 && age <= 300
                && (!"iphone".equals(decision.client) || decision.revision == iphoneRevision);
    }

    Decision decide(String client, String path) {
        Request request = new Request(client, path, elapsed.getAsLong());
        synchronized (this) {
            if (active == null || !pending.offer(request)) return null;
        }
        try {
            return request.result.get(300, TimeUnit.MILLISECONDS);
        } catch (Exception unavailable) {
            request.result.cancel(false);
            pending.remove(request);
            return null;
        }
    }

    private boolean verify(String domain, String message, String encoded) throws IOException {
        try {
            if (!encoded.matches("[A-Za-z0-9+/=]{8,100}")) return false;
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initVerify(trust.authority);
            signature.update((domain + message).getBytes(StandardCharsets.US_ASCII));
            return signature.verify(Base64.getDecoder().decode(encoded));
        } catch (java.security.GeneralSecurityException | IllegalArgumentException invalid) {
            throw new IOException("Invalid file authority signature", invalid);
        }
    }

    private static String line(InputStream input) throws IOException {
        StringBuilder result = new StringBuilder();
        while (result.length() < 512) {
            int value = input.read();
            if (value == '\n') return result.toString();
            if (value < 32 || value > 126) throw new IOException("Invalid policy frame");
            result.append((char) value);
        }
        throw new IOException("Policy frame limit");
    }

    private static void send(OutputStream out, String value) throws IOException {
        out.write((value + "\n").getBytes(StandardCharsets.US_ASCII));
        out.flush();
    }

    private synchronized void revision(String channel, long revision, String epoch) throws IOException {
        if (!channel.equals(active) || revision < iphoneRevision) throw new IOException("Stale policy revision");
        if (!epoch.matches("[a-f0-9]{32}") || (!issuerEpoch.isEmpty() && !issuerEpoch.equals(epoch))) {
            throw new IOException("Authority process changed within one channel");
        }
        issuerEpoch = epoch;
        lastProof = elapsed.getAsLong();
        iphoneRevision = revision;
    }

    void serve(InputStream input, OutputStream output) throws IOException {
        String channel = Probe.randomHex(16);
        synchronized (this) {
            if (active != null) { Probe.reply(output, "409 Conflict", ""); return; }
            active = channel;
            issuerEpoch = "";
            lastProof = Long.MIN_VALUE;
        }
        Request current = null;
        try {
            output.write(("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n"
                    + "Upgrade: ChakraFilePolicy/1\r\nX-Chakra-Channel: " + channel + "\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            output.flush();
            while (true) {
                current = pending.poll(80, TimeUnit.MILLISECONDS);
                if (current != null && current.result.isCancelled()) { current = null; continue; }
                long start = elapsed.getAsLong();
                if (current == null) {
                    String nonce = Probe.randomHex(32);
                    send(output, "PULSE|" + session + "|" + channel + "|" + nonce);
                    String[] response = line(input).split("\\|", -1);
                    if (response.length != 3 || !response[0].matches("[0-9]{1,12}") || !response[1].matches("[a-f0-9]{32}")) {
                        throw new IOException("Invalid policy pulse");
                    }
                    String body = trust.binding + "|" + session + "|" + channel + "|" + nonce + "|" + response[0] + "|" + response[1];
                    if (!verify(PULSE, body, response[2])) throw new IOException("Untrusted policy pulse");
                    revision(channel, Long.parseLong(response[0]), response[1]);
                } else {
                    String fingerprint = "iphone".equals(current.client) ? trust.iphoneFingerprint : trust.readerFingerprint;
                    String fields = session + "|" + channel + "|" + current.id + "|" + current.client
                            + "|" + fingerprint + "|" + current.path + "|" + current.nonce;
                    send(output, "READ|" + fields);
                    String[] response = line(input).split("\\|", -1);
                    if (response.length != 5 || !response[0].matches("[0-9]{1,12}")
                            || !response[1].matches("[01]") || !response[2].matches("[a-f0-9]{64}") || !response[3].matches("[a-f0-9]{32}")) throw new IOException("Invalid policy decision");
                    String body = trust.binding + "|" + fields + "|" + response[0] + "|" + response[1] + "|" + response[2] + "|" + response[3];
                    if (!verify(DOMAIN, body, response[4])) throw new IOException("Untrusted read decision");
                    long revision = Long.parseLong(response[0]);
                    if ("iphone".equals(current.client)) {
                        revision(channel, revision, response[3]);
                    } else {
                        synchronized (this) { revision(channel, iphoneRevision, response[3]); }
                    }
                    current.result.complete(new Decision(channel, current.client, revision, current.started,
                            "1".equals(response[1]), response[2]));
                    current = null;
                }
                long duration = elapsed.getAsLong() - start;
                if (duration < 0 || duration > 300) throw new IOException("File authority freshness lost");
            }
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            throw new IOException("File authority stopped", interrupted);
        } finally {
            synchronized (this) {
                if (channel.equals(active)) active = null;
                if (current != null) current.result.cancel(false);
                Request queued;
                while ((queued = pending.poll()) != null) queued.result.cancel(false);
            }
        }
    }

    synchronized String status() {
        long now = elapsed.getAsLong();
        boolean connected = active != null && lastProof != Long.MIN_VALUE && now >= lastProof && now - lastProof <= 300;
        return "\"grant_revision\":" + iphoneRevision + ",\"issuer_epoch\":\"" + issuerEpoch
                + "\",\"authority_connected\":" + connected;
    }
}
