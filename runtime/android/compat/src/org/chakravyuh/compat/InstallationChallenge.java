package org.chakravyuh.compat;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;

final class InstallationChallenge {
    interface Generate { void key(String challenge) throws Exception; }

    // Caller serializes access for the app. A proof never leaves the app before
    // the creation challenge is committed. A lost committed key needs recovery.
    static String obtain(Path directory, String request, boolean keyPresent, Generate generate) throws Exception {
        Path committed = directory.resolve("installation-key-challenge");
        Path pending = directory.resolve("installation-key-challenge.pending");
        if (Files.exists(committed)) {
            if (!keyPresent) throw new IOException("Previously prepared installation key is missing");
            return read(committed);
        }
        if (!keyPresent) {
            Files.write(pending, request.getBytes(StandardCharsets.US_ASCII));
            generate.key(request);
        }
        // A process may have stopped after generation and before the rename.
        String challenge = read(pending);
        Files.move(pending, committed, StandardCopyOption.ATOMIC_MOVE);
        return challenge;
    }

    private static String read(Path record) throws IOException {
        if (Files.size(record) != 64) throw new IOException("Invalid installation key record");
        String value = new String(Files.readAllBytes(record), StandardCharsets.US_ASCII);
        if (!value.matches("[0-9a-f]{64}")) throw new IOException("Invalid installation challenge");
        return value;
    }
}
