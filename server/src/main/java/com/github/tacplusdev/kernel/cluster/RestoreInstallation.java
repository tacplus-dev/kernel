// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.Bootstrap;
import com.github.tacplusdev.kernel.model.chassis.diskstore.Snapshot;
import com.github.tacplusdev.kernel.model.chassis.diskstore.StorePath;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import com.google.protobuf.ByteString;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.util.HexFormat;
import java.util.List;

/** One offline rebind under continuous installer ownership. Never starts Kernel or changes the marker. */
public final class RestoreInstallation {
    private RestoreInstallation() {}

    public static void main(String[] args) {
        run(args, InstallationMarker.PATH);
    }

    static void run(String[] args, Path marker) {
        var errors = System.err;
        var discard = new PrintStream(OutputStream.nullOutputStream());
        System.setOut(discard);
        System.setErr(discard);
        try {
            restore(args, marker);
        } catch (Exception failure) {
            errors.println("Kernel installation restore failed");
            System.exit(1);
        }
    }

    static void restore(String[] args, Path marker) throws IOException {
        var flags = List.of("--config", "--stopped", "--copy", "--replacement", "--pinned", "--measured",
                "--manifest-sha256", "--targets-sha256", "--max-bytes");
        if (args.length != flags.size() * 2) throw new IllegalArgumentException();
        for (int i = 0; i < flags.size(); i++) {
            if (!flags.get(i).equals(args[2 * i])) throw new IllegalArgumentException();
        }
        var configPath = Path.of(args[1]);
        var stopped = Path.of(args[3]);
        var copy = Path.of(args[5]);
        var replacement = Path.of(args[7]);
        var pinned = Path.of(args[9]);
        var measured = Path.of(args[11]);
        var manifest = digest(args[13]);
        var targets = digest(args[15]);
        if (!args[17].matches("[1-9][0-9]*")) throw new IllegalArgumentException();
        int limit = Integer.parseInt(args[17]);

        if (!configPath.isAbsolute() || !Files.isRegularFile(configPath) || !Files.isRegularFile(marker)) {
            throw new IllegalArgumentException();
        }
        var realConfig = configPath.toRealPath();
        var realMarker = marker.toRealPath();
        var roots = List.of(stopped, copy, replacement, pinned, measured);
        for (var root : roots) {
            if (!root.isAbsolute() || !Files.isDirectory(root, LinkOption.NOFOLLOW_LINKS)
                    || realConfig.startsWith(root.toRealPath())
                    || realMarker.startsWith(root.toRealPath())) {
                throw new IllegalArgumentException();
            }
        }
        requireSeparate(roots);
        var pinFile = primary(pinned, "kernel_backup_manifest");
        requireSeparate(List.of(pinFile, primary(measured, "kernel_backup_manifest"),
                primary(copy, "kernel_backup_manifest"), primary(copy, "kernel_disk_state"),
                primary(stopped, "kernel_disk_state"), configPath, marker));

        var config = Helpers.configDefaults(Bootstrap.parseConfig(configPath)).build();
        Helpers.validateConfig(config);
        ClusterServer.requireSingleNode(config);
        if (!config.hasInstallation() || !replacement.equals(Path.of(config.getDiskDir()))) {
            throw new IllegalArgumentException();
        }
        // rebind checks the copy against this same external digest.
        var payload = Snapshot.readStrict(pinFile, limit);
        var pinDigest = ByteString.copyFrom(IdentitySnapshot.sha256(payload));
        if (!manifest.equals(pinDigest)) throw new IllegalArgumentException();
        var latest = Helpers.kernelBackupManifestFromJson(java.nio.charset.StandardCharsets.UTF_8.newDecoder()
                .decode(java.nio.ByteBuffer.wrap(payload)).toString());
        var observations = BackupManifest.readPinned(measured, limit);
        Helpers.validateKernelBackupManifest(latest);
        Helpers.validateKernelBackupManifest(observations);
        if (!config.getClusterId().equals(latest.getClusterId())) throw new IllegalArgumentException();
        ManagedRestore.rebind(stopped, copy, replacement, marker, latest, observations,
                config.getInstallation(), manifest, targets, limit);
    }

    private static Path primary(Path root, String store) throws IOException {
        var file = StorePath.storePath(root, "/", store, ".snapshot");
        if (!Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)
                || !file.toRealPath().equals(root.toRealPath().resolve(root.relativize(file)))) {
            throw new IllegalArgumentException();
        }
        return file;
    }

    private static void requireSeparate(List<Path> paths) throws IOException {
        for (int i = 0; i < paths.size(); i++) {
            var first = paths.get(i).toRealPath();
            for (int j = 0; j < i; j++) {
                var second = paths.get(j).toRealPath();
                if (first.startsWith(second) || second.startsWith(first) || Files.isSameFile(first, second)) {
                    throw new IllegalArgumentException();
                }
            }
        }
    }

    private static ByteString digest(String hex) {
        if (!hex.matches("[0-9a-f]{64}")) throw new IllegalArgumentException();
        var value = ByteString.copyFrom(HexFormat.of().parseHex(hex));
        if (!InstallationMarker.validDigest(value)) throw new IllegalArgumentException();
        return value;
    }
}
