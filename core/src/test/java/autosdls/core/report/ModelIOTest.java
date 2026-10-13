package autosdls.core.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.nio.file.Path;
import java.util.List;

import autosdls.core.Repo;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;

class ModelIOTest {

    static final Path AALPY_MODEL = Repo.root().resolve(
            "core/src/test/resources/fixtures/aalpy/cryptolib_sa_lifecycle.dot");
    static final List<String> CORE = List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)");

    @Test
    void parsesTheAalpyPrototypeModel() throws Exception {
        CompactMealy<String, String> m = ModelIO.readMealy(AALPY_MODEL);
        assertEquals(3, m.size());
        assertEquals("OK", m.computeOutput(List.of("REKEY_SA", "START_SA")).lastSymbol());
        assertEquals("SA_INVALID_STATE", m.computeOutput(List.of("STOP_SA")).lastSymbol());
    }

    @Test
    void relabelAndCompare() throws Exception {
        CompactMealy<String, String> old = ModelIO.readMealy(AALPY_MODEL);
        CompactMealy<String, String> relabelled = ModelIO.relabelInputs(old, old.getInputAlphabet(), ModelIO.byBaseName(CORE));
        assertEquals(3, relabelled.size());
        assertEquals("OK", relabelled.computeOutput(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)")).lastSymbol());
        assertNull(ModelIO.separatingWord(relabelled, relabelled, CORE));

        // Perturb one output: the separating word must surface.
        CompactMealy<String, String> other = ModelIO.relabelInputs(old, old.getInputAlphabet(), ModelIO.byBaseName(CORE));
        var t = other.getTransition(other.getInitialState(), "START_SA(SPI_1)");
        other.setTransitionOutput(t, "SA_INVALID_STATE");
        assertNotNull(ModelIO.separatingWord(relabelled, other, CORE));
    }
}
