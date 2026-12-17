package com.github.tacplusdev.kernel.cluster;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class InstallationMarkerTest {
    private static final String INSTALL = "c22b8a73-a2d1-4e33-a511-8366691aed02";
    private static final String VOLUME = "d3db2459-b247-4446-bf1a-86215c9c8958";
    private static final String MARKER = """
            {"version":1,"phase":"established","installation_id":"%s","volume_id":"%s"}
            """.formatted(INSTALL, VOLUME).strip();

    @TempDir Path root;

    private boolean check(String json) throws IOException {
        return InstallationMarker.read(
                Files.writeString(root.resolve("marker.json"), json), INSTALL, VOLUME).initializing;
    }

    @Test void onlyInitializationPermitsMissingState() throws IOException {
        assertFalse(check(MARKER));
        assertTrue(check(MARKER.replace("established", "initializing")));
    }

    @Test void refusesMissingMarkerAndUnknownPhase() {
        assertThrows(IOException.class, () -> InstallationMarker.read(
                root.resolve("missing"), INSTALL, VOLUME));
        for (String phase : List.of("restoring", "pending", "", "ESTABLISHED")) {
            assertThrows(IOException.class, () -> check(MARKER.replace("established", phase)));
        }
    }

    @Test void refusesAmbiguousInput() {
        for (String json : List.of(MARKER + "{}", MARKER.substring(1), MARKER.replace("1,", "\"1\","),
                MARKER.replace("1,", "2,"), MARKER.replace("1,", "1.0,"), MARKER.replace("1,", "1,\"version\":1,"),
                MARKER.replace("1,", "1,\"extra\":true,"), MARKER.replace("volume_id", "other"),
                MARKER.replace("\"phase\":\"established\",", ""), "{}", "null")) {
            assertThrows(IOException.class, () -> check(json));
        }
    }

    @Test void refusesDifferentIdentities() {
        assertThrows(IOException.class, () -> check(MARKER.replace(VOLUME, INSTALL)));
        assertThrows(IOException.class, () -> check(MARKER.replace(INSTALL, VOLUME)));
    }

    @Test void refusesEvenMatchingNoncanonicalOrNilIdentities() throws IOException {
        for (String bad : List.of(INSTALL.toUpperCase(), "1-1-1-1-1", "00000000-0000-0000-0000-000000000000")) {
            Path path = Files.writeString(root.resolve("marker.json"), MARKER.replace(INSTALL, bad));
            assertThrows(IOException.class, () -> InstallationMarker.read(path, bad, VOLUME));
        }
    }
}
