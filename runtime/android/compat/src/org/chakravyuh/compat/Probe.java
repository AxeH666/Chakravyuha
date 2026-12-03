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
    interface IdentityCheck {
        String prove(String nonce) throws Exception;
    }

    private final boolean fileMode;
    private IdentityCheck identityCheck;
    private int lookups;

    Probe(String fingerprint) {
        this(fingerprint, null);
    }

    Probe(String fingerprint, IdentityCheck identityCheck) {
        this(fingerprint, identityCheck, false);
    }

    Probe(String fingerprint, IdentityCheck identityCheck, boolean fileMode) {
        this.fileMode = fileMode;
        this.fingerprint = fingerprint;
        this.identityCheck = identityCheck;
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

    // Called serially. Each connection handles one bounded request and then closes.
    void handle(InputStream input, OutputStream out, Consumer<String> observed) throws IOException {
        handle(input, out, observed, null, "anonymous");
    }

    static String[] header(InputStream input) throws IOException {
        ByteArrayOutputStream header = new ByteArrayOutputStream();
        int end = 0;
        while (header.size() < 4096) {
            int b = input.read();
            if (b < 0 || b > 126 || (b < 32 && b != 13 && b != 10 && b != 9)) return null;
            header.write(b);
            end = (end << 8) | b;
            if (end == 0x0d0a0d0a) break;
        }
        if (end != 0x0d0a0d0a) return null;
        return header.toString("US-ASCII").split("\\r\\n");
    }

    void handle(InputStream input, OutputStream out, Consumer<String> observed, FileDemo demo, String client)
            throws IOException {
        String[] lines = header(input);
        if (lines == null) return;
        String[] request = lines[0].split(" ", -1);
        if (request.length != 3 || !"HTTP/1.1".equals(request[2])) {
            reply(out, "400 Bad Request", "");
            return;
        }
        String path = request[1];
        boolean registration = "POST".equals(request[0]) && "/api/localsend/v2/register".equals(path);
        if (registration ? !discardRegisterMetadata(lines, input) : !"GET".equals(request[0])) {
            reply(out, "400 Bad Request", "");
            return;
        }
        if (registration || path.matches("/api/localsend/v[12]/info(\\?fingerprint=[A-Za-z0-9:_%-]{1,192})?")) {
            String alias = "Chakra-" + randomHex(5);
            String body = "{\"alias\":\"" + alias + "\",\"version\":\"2.1\",\"deviceModel\":\"Wi-Fi check\","
                    + "\"deviceType\":\"mobile\",\"fingerprint\":\"" + fingerprint
                    + "\",\"port\":45443,\"protocol\":\"https\",\"download\":false}";
            reply(out, "200 OK", body);
            observed.accept("Lookup " + ++lookups + " answered. Match this label on the iPhone: " + alias);
            return;
        }
        if (demo != null) {
            if ("/file-authority".equals(path)) {
                if (!"policy-authority".equals(client) || demo.policy == null) {
                    reply(out, "403 Forbidden", "");
                    return;
                }
                int upgrades = 0, connections = 0;
                boolean valid = true;
                for (int i = 1; i < lines.length; i++) {
                    if (lines[i].regionMatches(true, 0, "Upgrade:", 0, 8)) {
                        upgrades++;
                        valid &= lines[i].substring(8).trim().equalsIgnoreCase("ChakraFilePolicy/1");
                    }
                    if (lines[i].regionMatches(true, 0, "Connection:", 0, 11)) {
                        connections++;
                        valid &= lines[i].substring(11).trim().equalsIgnoreCase("Upgrade");
                    }
                }
                if (!valid || upgrades != 1 || connections != 1) { reply(out, "400 Bad Request", ""); return; }
                demo.policy.serve(input, out);
                return;
            }
            if (path.matches("/probe/[0-9a-f]{32}")) {
                String grant = "";
                boolean seen = false;
                for (int i = 1; i < lines.length; i++) {
                    if (lines[i].regionMatches(true, 0, "X-Chakra-Grant:", 0, 15)) {
                        String value = lines[i].substring(15).trim();
                        if (seen || !value.matches("[a-f0-9]{64}")) {
                            reply(out, "403 Forbidden", "");
                            return;
                        }
                        seen = true;
                        grant = value;
                    }
                }
                demo.read(path, client, input, out, observed, grant);
                return;
            }
            if (!"main-laptop".equals(client)) { reply(out, "403 Forbidden", ""); return; }
            if ("/demo-status".equals(path)) { reply(out, "200 OK", demo.status()); return; }
            if (!path.matches("/demo-enrollment/[0-9a-f]{64}")) { reply(out, "404 Not Found", ""); return; }
            IdentityCheck check = identityCheck;
            if (check == null) { reply(out, "409 Conflict", ""); return; }
            identityCheck = null;
            try {
                String proof = check.prove(path.substring("/demo-enrollment/".length()));
                reply(out, "200 OK", proof);
            } catch (Exception unavailable) { reply(out, "503 Service Unavailable", ""); }
            return;
        }
        boolean identity = path.matches("/identity/[0-9a-f]{64}");
        boolean preparation = path.matches("/prepare/[0-9a-f]{64}");
        if (!identity && !preparation && !path.matches("/probe/[0-9a-f]{32}")) {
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
        if (identity || preparation) {
            IdentityCheck check = identityCheck;
            if (check == null || preparation != fileMode) {
                reply(out, "409 Conflict", "");
                return;
            }
            identityCheck = null;
            String proof;
            try {
                proof = check.prove(path.substring(path.lastIndexOf('/') + 1));
            } catch (Exception unavailable) {
                reply(out, "503 Service Unavailable", "");
                observed.accept("Hardware check unavailable. No admission issued.");
                return;
            }
            reply(out, "200 OK", proof);
            observed.accept("Proof returned. The main laptop must verify it.");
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

    // LocalSend 1.19 posts a fixed-length JSON descriptor. Its fields are untrusted
    // and unnecessary for this public lookup. Never store or reflect sender metadata.
    private static boolean discardRegisterMetadata(String[] lines, InputStream input) throws IOException {
        int length = -1;
        boolean json = false;
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) return false;
            String name = lines[i].substring(0, colon);
            String value = lines[i].substring(colon + 1).trim();
            if ("Content-Length".equalsIgnoreCase(name)) {
                if (length != -1 || !value.matches("[1-9][0-9]{0,3}")) return false;
                length = Integer.parseInt(value);
            } else if ("Content-Type".equalsIgnoreCase(name)) {
                if (json || !"application/json".equalsIgnoreCase(value)) return false;
                json = true;
            } else if ("Transfer-Encoding".equalsIgnoreCase(name)) {
                return false;
            }
        }
        if (!json || length < 1 || length > 4096) return false;
        for (int i = 0; i < length; i++) {
            if (input.read() == -1) return false;
        }
        return true;
    }

    static void reply(OutputStream out, String status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
        String header = "HTTP/1.1 " + status + "\r\nContent-Type: application/json\r\nContent-Length: "
                + bytes.length + "\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
        out.write(header.getBytes(StandardCharsets.US_ASCII));
        out.write(bytes);
        out.flush();
    }
}
