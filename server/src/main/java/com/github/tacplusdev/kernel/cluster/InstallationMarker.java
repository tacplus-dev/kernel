package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.model.types.services.kernel.Kernel;
import com.google.gson.Strictness;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.protobuf.ByteString;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.UUID;

/** The installer owns marker.json. Expected identities must come from independent evidence. */
final class InstallationMarker {
    static final Path PATH = Path.of("/etc/tacplus/installation/marker.json");

    static InstallationMarker forStartup(Path path, Kernel.KernelInstallation receipt) {
        if (receipt == null) {
            if (Files.notExists(path.getParent(), java.nio.file.LinkOption.NOFOLLOW_LINKS)) {
                return null;
            }
            throw new IllegalStateException("Installation mount requires a configured receipt");
        }
        try {
            return read(path, receipt.getInstallationId(), receipt.getVolumeId());
        } catch (IOException e) {
            throw new IllegalStateException("Missing or invalid kernel installation marker", e);
        }
    }

    static InstallationMarker requireEstablished(Path path, Kernel.KernelInstallation receipt) {
        var marker = forStartup(path, receipt);
        if (marker != null && marker.initializing) {
            throw new IllegalStateException("Kernel installation is not established");
        }
        return marker;
    }

    final String installationId;
    final String volumeId;
    final boolean initializing;

    private InstallationMarker(String installationId, String volumeId, boolean initializing) {
        this.installationId = installationId;
        this.volumeId = volumeId;
        this.initializing = initializing;
    }

    static InstallationMarker read(Path path, String installationId, String volumeId) throws IOException {
        var fields = new HashMap<String, String>();
        try (var reader = new JsonReader(Files.newBufferedReader(path))) {
            reader.setStrictness(Strictness.STRICT);
            if (reader.peek() != JsonToken.BEGIN_OBJECT) {
                throw new IOException("Expected installation marker object");
            }
            reader.beginObject();
            while (reader.hasNext()) {
                String name = reader.nextName();
                JsonToken type = switch (name) {
                    case "version" -> JsonToken.NUMBER;
                    case "phase", "installation_id", "volume_id" -> JsonToken.STRING;
                    default -> throw new IOException("Unknown installation marker field");
                };
                if (reader.peek() != type || fields.put(name, reader.nextString()) != null) {
                    throw new IOException("Invalid installation marker field");
                }
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT || fields.size() != 4 || !"1".equals(fields.get("version"))) {
                throw new IOException("Incomplete or unsupported installation marker");
            }
        }
        if (!matches(fields.get("installation_id"), installationId) || !matches(fields.get("volume_id"), volumeId)) {
            throw new IOException("Installation marker identity mismatch");
        }
        boolean initializing = switch (fields.get("phase")) {
            case "initializing" -> true;
            case "established" -> false;
            default -> throw new IOException("Unsupported installation phase");
        };
        return new InstallationMarker(installationId, volumeId, initializing);
    }

    // Offline only. Compare the exact v1 document with independent evidence. Never return a
    // startup marker here: neither initialization nor serving is permitted during restore.
    static void requireRestoring(Path path, Kernel.KernelInstallation target, ByteString manifestSha256,
            ByteString targetsSha256) throws IOException {
        if (target == null || !canonicalId(target.getInstallationId()) || !canonicalId(target.getVolumeId())) {
            throw new IOException("Missing or invalid restore receipt");
        }
        byte[] expected = """
                {"version":1,"phase":"restoring","installation_id":"%s","volume_id":"%s","manifest_sha256":"%s","targets_sha256":"%s"}\
                """.formatted(target.getInstallationId(), target.getVolumeId(), digestHex(manifestSha256),
                        digestHex(targetsSha256)).getBytes(StandardCharsets.UTF_8);
        try (var input = Files.newInputStream(path)) {
            if (!Arrays.equals(expected, input.readNBytes(expected.length + 1))) {
                throw new IOException("Restore marker does not match authorized inputs");
            }
        }
    }

    private static final ByteString ZERO_DIGEST = ByteString.copyFrom(new byte[32]);

    static boolean validDigest(ByteString value) {
        return value != null && value.size() == 32 && !value.equals(ZERO_DIGEST);
    }

    private static String digestHex(ByteString value) throws IOException {
        if (!validDigest(value)) {
            throw new IOException("Missing or invalid restore digest");
        }
        return HexFormat.of().formatHex(value.toByteArray());
    }

    private static boolean matches(String value, String expected) {
        return value.equals(expected) && canonicalId(value);
    }

    static boolean canonicalId(String value) {
        try {
            UUID id = UUID.fromString(value);
            return value.equals(id.toString()) && !id.equals(new UUID(0, 0));
        } catch (IllegalArgumentException invalid) {
            return false;
        }
    }
}
