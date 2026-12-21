// Copyright (c) 2026 Jody Scott
// SPDX-License-Identifier: Apache-2.0
package com.github.tacplusdev.kernel.cluster;

import com.github.tacplusdev.kernel.Bootstrap;
import com.github.tacplusdev.kernel.model.types.services.kernel.Helpers;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Path;

/** One-shot installer entrypoint on a stopped, exclusively mounted read-only Kernel volume. */
public final class VerifyInstallation {
    private VerifyInstallation() {}

    public static void main(String[] args) {
        run(args, InstallationMarker.PATH);
    }

    static void run(String[] args, Path marker) {
        // This is a dedicated process. Keep diagnostics from libraries and parsers
        // off both installer channels, including when a config or snapshot is invalid.
        var output = System.out;
        var errors = System.err;
        var discard = new PrintStream(OutputStream.nullOutputStream());
        System.setOut(discard);
        System.setErr(discard);
        try {
            if (args.length != 2 || !args[0].equals("--config") || !Path.of(args[1]).isAbsolute()) {
                throw new IllegalArgumentException();
            }
            var config = Helpers.configDefaults(Bootstrap.parseConfig(Path.of(args[1]))).build();
            Helpers.validateConfig(config);
            var identity = IdentitySnapshot.verifyStoppedInstallation(config, marker);
            output.println(Helpers.kernelInstallationToJson(identity));
        } catch (Exception failure) {
            // Neither config nor disk exception messages are suitable for installer logs.
            errors.println("Kernel installation verification failed");
            System.exit(1);
        }
    }
}
