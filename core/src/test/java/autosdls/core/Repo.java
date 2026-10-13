package autosdls.core;

import java.nio.file.Files;
import java.nio.file.Path;

/** Repository root, from the module or repository working directory. */
public final class Repo {
    public static Path root() {
        for (Path p : new Path[] {Path.of(""), Path.of("..")}) {
            if (Files.isDirectory(p.resolve("catalogue")) && Files.isDirectory(p.resolve("adapters"))) {
                return p.toAbsolutePath().normalize();
            }
        }
        throw new IllegalStateException("repository root not found from " + Path.of("").toAbsolutePath());
    }

    private Repo() {}
}
