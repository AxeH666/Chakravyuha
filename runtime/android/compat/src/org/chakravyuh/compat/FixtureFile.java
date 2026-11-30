package org.chakravyuh.compat;

import java.io.IOException;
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
        if (!Files.exists(file)) {
            if (Files.exists(directory.resolve("installation-key-challenge"))) {
                throw new IOException("Previously prepared file is missing");
            }
            byte[] data = new byte[SIZE];
            new SecureRandom().nextBytes(data);
            Path temp = directory.resolve("synthetic-resource.pending");
            Files.write(temp, data);
            Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE);
        }
        return commitment(directory);
    }

    static String commitment(Path directory) throws Exception {
        Path file = directory.resolve("synthetic-resource.bin");
        if (Files.size(file) != SIZE) throw new IOException("Invalid synthetic file length");
        byte[] data = Files.readAllBytes(file);
        if (data.length != SIZE) throw new IOException("Incomplete synthetic file");
        return Probe.hex(MessageDigest.getInstance("SHA-256").digest(data));
    }
}
