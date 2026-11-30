package org.chakravyuh.compat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.security.SecureRandom;

// The only file is in this app's no-backup directory. No caller supplies a pathname.
final class FixtureFile {
    static final int SIZE = 4096;

    static synchronized String prepare(Path directory) throws Exception {
        Path file = directory.resolve("synthetic-resource.bin");
        Path anchor = directory.resolve("synthetic-resource.sha256");
        if (!Files.exists(file)) {
            if (Files.exists(anchor) || Files.exists(directory.resolve("installation-key-challenge"))) {
                throw new IOException("Previously prepared file is missing");
            }
            byte[] data = new byte[SIZE];
            new SecureRandom().nextBytes(data);
            Path temp = directory.resolve("synthetic-resource.pending");
            Files.write(temp, data);
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE);
        }
        String digest = commitment(directory);
        if (Files.exists(anchor)) {
            if (Files.size(anchor) != 64 || !digest.equals(new String(Files.readAllBytes(anchor), StandardCharsets.US_ASCII))) {
                throw new IOException("Private file commitment changed");
            }
        } else {
            if (Files.exists(directory.resolve("installation-key-challenge"))) throw new IOException("Missing commitment");
            Path temp = directory.resolve("synthetic-resource.sha256.pending");
            Files.write(temp, digest.getBytes(StandardCharsets.US_ASCII));
            Files.move(temp, anchor, StandardCopyOption.ATOMIC_MOVE);
        }
        return digest;
    }

    static String commitment(Path directory) throws Exception {
        return Probe.hex(MessageDigest.getInstance("SHA-256").digest(read(directory)));
    }

    static byte[] read(Path directory) throws IOException {
        Path file = directory.resolve("synthetic-resource.bin");
        if (Files.size(file) != SIZE) throw new IOException("Invalid synthetic file length");
        byte[] data = Files.readAllBytes(file);
        if (data.length != SIZE) throw new IOException("Incomplete synthetic file");
        return data;
    }
}
