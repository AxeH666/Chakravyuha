package org.chakravyuh.compat;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.Signature;
import java.util.Base64;
import java.util.function.Consumer;
import java.util.function.LongSupplier;

final class FileDemo {
    interface Live { void check() throws IOException; }
    private final FileDemoTrust trust;
    private final Path directory;
    private final Live live;
    private final LongSupplier elapsed;
    private final String session = Probe.randomHex(16);
    private int denied, anonymousDenials, iphoneDenials, reads;
    private String lastDeniedPath = "", lastDeniedClient = "";

    FileDemo(FileDemoTrust trust, Path directory, Live live, LongSupplier elapsed) {
        this.trust = trust;
        this.directory = directory;
        this.live = live;
        this.elapsed = elapsed;
    }

    String status() {
        return "{\"session\":\"" + session + "\",\"binding\":\"" + trust.binding
                + "\",\"policy_revision\":\"" + trust.policyRevision
                + "\",\"iphone_denials\":" + iphoneDenials + ",\"last_denied_client\":\"" + lastDeniedClient
                + "\",\"last_denied_path\":\"" + lastDeniedPath + "\",\"reads\":" + reads + ",\"denials\":" + denied + ",\"anonymous_denials\":" + anonymousDenials + "}";
    }

    private void deny(OutputStream out, Consumer<String> observed) throws IOException {
        Probe.reply(out, "403 Forbidden", "");
        denied++;
        observed.accept("Private file: " + denied + " refused, " + reads + " delivered.");
    }

    // One TLS session, one phone-generated challenge, one decision for one read.
    // The private bytes are opened only after reader authentication and live policy.
    void read(String path, String client, InputStream input, OutputStream out, Consumer<String> observed)
            throws IOException {
        live.check();
        if (!"main-laptop".equals(client)) {
            lastDeniedPath = path;
            lastDeniedClient = client;
            if ("iphone".equals(client)) iphoneDenials++;
            else anonymousDenials++;
            deny(out, observed);
            return;
        }
        String challenge = Probe.randomHex(32);
        long start = elapsed.getAsLong();
        String first = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Chakra\r\nContent-Length: 64\r\n"
                + "Cache-Control: no-store\r\nConnection: keep-alive\r\n\r\n" + challenge;
        out.write(first.getBytes(StandardCharsets.US_ASCII));
        out.flush();
        String[] lines = Probe.header(input);
        String auth = null;
        if (lines != null && lines[0].equals("GET " + path + " HTTP/1.1")) {
            for (int i = 1; i < lines.length; i++) {
                if (lines[i].regionMatches(true, 0, "Authorization:", 0, 14)) {
                    if (auth != null) { deny(out, observed); return; }
                    auth = lines[i].substring(14).trim();
                }
            }
        }
        if (auth == null || !auth.matches("Chakra [a-f0-9]{64}\\.[A-Za-z0-9+/=]{8,100}")) {
            deny(out, observed); return;
        }
        String[] proof = auth.substring(7).split("\\.", 2);
        String signed = "CHAKRAVYUH-ANDROID-FILE-READ-v1\0" + trust.binding + "|" + proof[0]
                + "|" + path + "|" + challenge;
        byte[] data;
        try {
            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(trust.authority);
            verifier.update(signed.getBytes(StandardCharsets.US_ASCII));
            if (!verifier.verify(Base64.getDecoder().decode(proof[1])) || !fresh(start)) {
                deny(out, observed); return;
            }
            live.check();
            data = FixtureFile.read(directory);
            if (!Probe.hex(MessageDigest.getInstance("SHA-256").digest(data)).equals(trust.file)) {
                deny(out, observed); return;
            }
        } catch (java.security.GeneralSecurityException | IllegalArgumentException invalid) {
            deny(out, observed); return;
        }
        live.check();
        if (!fresh(start)) { deny(out, observed); return; }
        out.write(("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: "
                + data.length + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n")
                .getBytes(StandardCharsets.US_ASCII));
        out.write(data);
        out.flush();
        reads++;
        observed.accept("Main laptop received the private file. On iphone run python3 chakra.pyz");
    }

    private boolean fresh(long start) {
        long delta = elapsed.getAsLong() - start;
        return delta >= 0 && delta <= 300;
    }
}
