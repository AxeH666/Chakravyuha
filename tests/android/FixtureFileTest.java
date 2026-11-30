package org.chakravyuh.compat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;

public final class FixtureFileTest {
    public static void main(String[] args) throws Exception {
        Path directory = Path.of(args[0]);
        String first = FixtureFile.prepare(directory);
        Path file = directory.resolve("synthetic-resource.bin");
        byte[] bytes = Files.readAllBytes(file);
        if (bytes.length != 4096 || !first.equals(Probe.hex(MessageDigest.getInstance("SHA-256").digest(bytes)))) {
            throw new AssertionError("Incorrect local commitment");
        }
        if (!first.equals(FixtureFile.prepare(directory))) throw new AssertionError("Unexpected replacement");
        Files.write(file, new byte[4096]);
        try { FixtureFile.prepare(directory); throw new AssertionError("Same-length replacement accepted"); }
        catch (IOException expected) { }
        Files.write(file, new byte[3]);
        try { FixtureFile.prepare(directory); throw new AssertionError("Damaged file accepted"); }
        catch (IOException expected) { }
        String a = "a".repeat(64);
        String b = "b".repeat(64);
        InstallationChallenge.Generate interrupted = nonce -> { throw new IOException("Simulated generation failure"); };
        try { InstallationChallenge.obtain(directory, a, false, interrupted); throw new AssertionError("Expected refusal"); }
        catch (IOException expected) { }
        String origin = InstallationChallenge.obtain(directory, b, false, nonce -> {
            if (!nonce.equals(b)) throw new AssertionError("Expected fresh challenge");
        });
        if (!origin.equals(b)) throw new AssertionError("Retry failed");
        if (!InstallationChallenge.obtain(directory, a, true, interrupted).equals(b)) throw new AssertionError("Key replaced");
        try { InstallationChallenge.obtain(directory, a, false, interrupted); throw new AssertionError("Lost key replaced"); }
        catch (IOException expected) { }
        Path restarted = Files.createDirectory(directory.resolve("restart"));
        Files.writeString(restarted.resolve("installation-key-challenge.pending"), a);
        if (!InstallationChallenge.obtain(restarted, b, true, interrupted).equals(a)) {
            throw new AssertionError("Interrupted generation lost its original challenge");
        }
        Files.writeString(directory.resolve("installation-key-challenge"), "prior");
        Files.delete(file);
        try { FixtureFile.prepare(directory); throw new AssertionError("Missing registered file replaced"); }
        catch (IOException expected) { }
    }
}
