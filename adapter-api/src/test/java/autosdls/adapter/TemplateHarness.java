package autosdls.adapter;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

/** Locates {@code adapters/template} from the module or repository working directory. */
final class TemplateHarness {

    static Path dir() {
        for (Path p : new Path[] {Path.of("adapters/template"), Path.of("../adapters/template")}) {
            if (Files.isDirectory(p)) {
                return p.toAbsolutePath().normalize();
            }
        }
        throw new IllegalStateException("adapters/template not found from " + Path.of("").toAbsolutePath());
    }

    static AdapterDescriptor descriptor() throws IOException {
        return AdapterDescriptor.load(dir());
    }

    private TemplateHarness() {}
}
