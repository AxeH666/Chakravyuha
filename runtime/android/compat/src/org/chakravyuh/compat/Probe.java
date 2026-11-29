package org.chakravyuh.compat;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.HashSet;
import java.util.Set;
import java.util.function.Consumer;

final class Probe {
    static final int PORT = 45443;
    private static final SecureRandom RANDOM = new SecureRandom();
    final String token = randomHex(16);
    private final String fingerprint;
    private final Set<String> challenges = new HashSet<>();
    private int lookups;

    Probe(String fingerprint) {
        this.fingerprint = fingerprint;
    }

    static String hex(byte[] bytes) {
        StringBuilder value = new StringBuilder();
        for (byte b : bytes) value.append(String.format(java.util.Locale.ROOT, "%02x", b & 255));
        return value.toString();
    }

    static String randomHex(int bytes) {
        byte[] value = new byte[bytes];
        RANDOM.nextBytes(value);
        return hex(value);
    }

    // Called serially. Read only a bounded ASCII header from this TLS connection.
    void handle(InputStream input, OutputStream out, Consumer<String> observed) throws IOException {
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        int end = 0;
        while (header.size() < 4096) {
            int b = input.read();
            if (b < 0 || b > 126 || (b < 32 && b != 13 && b != 10 && b != 9)) return;
            header.write(b);
            end = (end << 8) | b;
            if (end == 0x0d0a0d0a) break;
        }
        if (end != 0x0d0a0d0a) return;
        String[] lines = header.toString("US-ASCII").split("\\r\\n");
        String[] request = lines[0].split(" ", -1);
        if (request.length != 3 || !"GET".equals(request[0]) || !"HTTP/1.1".equals(request[2])) {
            reply(out, "400 Bad Request", "");
            return;
        }
        String path = request[1];
        if (path.matches("/api/localsend/v[12]/info(\\?fingerprint=[A-Za-z0-9:_%-]{1,192})?")) {
            String alias = "Chakra-" + randomHex(5);
            String body = "{\"alias\":\"" + alias + "\",\"version\":\"2.1\",\"deviceModel\":\"Wi-Fi check\","
                    + "\"deviceType\":\"mobile\",\"fingerprint\":\"" + fingerprint
                    + "\",\"port\":45443,\"protocol\":\"https\",\"download\":false}";
            reply(out, "200 OK", body);
            observed.accept("Lookup " + ++lookups + " answered. Match this label on the iPhone: " + alias);
            return;
        }
        if (!path.matches("/probe/[0-9a-f]{32}")) {
            reply(out, "404 Not Found", "");
            return;
        }
        String auth = null;
        for (int index = 1; index < lines.length; index++) {
            if (lines[index].regionMatches(true, 0, "Authorization:", 0, 14)) {
                if (auth != null) { reply(out, "400 Bad Request", ""); return; }
                auth = lines[index].substring(14).trim();
            }
        }
        if (auth == null || !MessageDigest.isEqual(("Bearer " + token).getBytes(StandardCharsets.US_ASCII),
                auth.getBytes(StandardCharsets.US_ASCII))) {
            reply(out, "403 Forbidden", "");
            return;
        }
        String nonce = path.substring(7);
        if (challenges.size() >= 32 || !challenges.add(nonce)) {
            reply(out, "409 Conflict", "");
            return;
        }
        reply(out, "200 OK", "{\"challenge\":\"" + nonce + "\"}");
        observed.accept("Authenticated laptop challenges answered: " + challenges.size());
    }

    private static void reply(OutputStream out, String status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
        String header = "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: "
                + bytes.length + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
        out.write(header.getBytes(StandardCharsets.US_ASCII));
        out.write(bytes);
        out.flush();
    }
}
