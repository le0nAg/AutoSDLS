package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.nio.file.Path;
import java.util.List;

import autosdls.core.Repo;
import autosdls.core.config.RunConfig;
import autosdls.core.report.ModelIO;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Migration phase 3 gate: the LearnLib pipeline over the CryptoLib adapter reproduces the model
 * the AALpy prototype learned on 10-08-2026. Skipped when the adapter image is not built
 * ({@code make build-adapter name=cryptolib}).
 */
class CryptoLibGateTest {

    static final Path AALPY_MODEL = Repo.root().resolve(
            "core/src/test/resources/fixtures/aalpy/cryptolib_sa_lifecycle.dot");

    @TempDir
    Path tmp;

    @Test
    void reproducesTheAalpyModel() throws Exception {
        assumeTrue(imageExists("autosdls-adapter-cryptolib"), "adapter image not built");

        RunConfig c = RunConfig.defaults();
        // The superset alphabet: adapter.yaml's output table grew with D4/D5 (BAD_FECF,
        // FRAME_TOO_LONG), which validateAgainst requires the run's alphabet to contain. The
        // `core` batch selects the same four symbols as the original run, so the reproduction
        // itself is unchanged.
        c.alphabet = Repo.root().resolve("catalogue/alphabet-d45.yaml");
        c.batches = List.of("core");
        LearnRun.Result r = LearnRun.run(Repo.root().resolve("adapters/cryptolib"), c, tmp, "gate");

        CompactMealy<String, String> old = ModelIO.readMealy(AALPY_MODEL);
        CompactMealy<String, String> reference = ModelIO.relabelInputs(old, old.getInputAlphabet(),
                ModelIO.byBaseName(r.alphabet()));
        assertEquals(3, r.model().size());
        assertNull(ModelIO.separatingWord(reference, r.model(), r.alphabet()), "learned model differs from the AALpy one");
    }

    private static boolean imageExists(String image) {
        try {
            Process p = new ProcessBuilder("docker", "image", "inspect", image)
                    .redirectErrorStream(true).redirectOutput(ProcessBuilder.Redirect.DISCARD).start();
            return p.waitFor() == 0;
        } catch (Exception e) {
            return false;
        }
    }
}
