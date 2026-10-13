package autosdls.core.report;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import autosdls.core.Repo;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code autosdls diff}: the divergence set of two models, grouped by common access sequence. */
class ModelDiffTest {

    static final List<String> CORE = ModelIOTest.CORE;

    @TempDir
    Path tmp;

    /** The AALpy prototype's 3-state lifecycle, relabelled onto the current core symbols. */
    static CompactMealy<String, String> reference() throws Exception {
        CompactMealy<String, String> old = ModelIO.readMealy(ModelIOTest.AALPY_MODEL);
        return ModelIO.relabelInputs(old, old.getInputAlphabet(), ModelIO.byBaseName(CORE));
    }

    @Test
    void equivalentModelsHaveAnEmptyDivergenceSet() throws Exception {
        ModelDiff d = ModelDiff.of("a", reference(), CORE, "b", reference(), CORE);
        assertTrue(d.equivalent());
        assertEquals(0, d.count());
        assertEquals(3, d.productStates());
        assertNull(ModelIO.separatingWord(reference(), reference(), CORE));
        // the learned gate-core model is the prototype's, on the shared alphabet
        CompactMealy<String, String> learned = ModelIO.readMealy(Repo.root().resolve("core/src/test/resources/fixtures/cryptolib/gate-core/cryptolib_sdls.dot"));
        assertTrue(ModelDiff.of("aalpy", reference(), CORE, "learnlib", learned, learned.getInputAlphabet()).equivalent());
    }

    @Test
    void enumeratesEveryFirstDivergenceGroupedByCommonPrefix() throws Exception {
        // The specified lifecycle (template harness: guards enforced) against a candidate that also
        // accepts START_SA in Unkeyed and REKEY_SA in Keyed (the prototype's own deviations).
        CompactMealy<String, String> spec = reference();
        // make `spec` strict: START_SA outside Keyed and REKEY_SA outside Unkeyed answer SA_INVALID_STATE
        Integer unkeyed = spec.getInitialState();
        Integer keyed = spec.getSuccessor(unkeyed, "REKEY_SA(SPI_1, KEY_A)");
        Integer operational = spec.getSuccessor(keyed, "START_SA(SPI_1)");
        spec.setTransition(unkeyed, "START_SA(SPI_1)", unkeyed, "SA_INVALID_STATE");
        spec.setTransition(keyed, "REKEY_SA(SPI_1, KEY_A)", keyed, "SA_INVALID_STATE");
        spec.setTransition(operational, "REKEY_SA(SPI_1, KEY_A)", operational, "SA_INVALID_STATE");
        spec.setTransition(operational, "START_SA(SPI_1)", operational, "SA_INVALID_STATE");
        CompactMealy<String, String> cand = reference();

        ModelDiff d = ModelDiff.of("spec", spec, CORE, "impl", cand, CORE);
        assertFalse(d.equivalent());
        assertNotNull(ModelIO.separatingWord(spec, cand, CORE));
        // every group is reached by a prefix both models answer alike, and lists only differing outputs
        for (ModelDiff.Group g : d.groups()) {
            assertEquals(spec.computeOutput(g.prefix()), cand.computeOutput(g.prefix()), g.prefixTrace());
            for (ModelDiff.Difference x : g.differences()) {
                assertEquals(x.referenceOutput(), spec.computeOutput(append(g.prefix(), x.input())).lastSymbol());
                assertEquals(x.candidateOutput(), cand.computeOutput(append(g.prefix(), x.input())).lastSymbol());
                assertFalse(x.referenceOutput().equals(x.candidateOutput()));
            }
        }
        // the divergences are exactly the four edges made strict, each at its own common prefix
        assertEquals(4, d.count());
        assertEquals(Map.of("START_SA(SPI_1)", 2, "REKEY_SA(SPI_1, KEY_A)", 2), d.byInput());
        ModelDiff.Group initial = d.groups().get(0);
        assertEquals(List.of(), initial.prefix());
        assertEquals(List.of(new ModelDiff.Difference("START_SA(SPI_1)", "SA_INVALID_STATE", "OK")), initial.differences());
        assertTrue(d.groups().stream().anyMatch(g -> g.prefix().equals(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)"))
                && g.differences().size() == 2));

        // text and JSON carry the same set
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        d.print(new PrintStream(bos, true, StandardCharsets.UTF_8));
        String text = bos.toString(StandardCharsets.UTF_8);
        assertTrue(text.contains("DIFFERENT: 4 divergence(s) in 3 state(s)"), text);
        assertTrue(text.contains("after REKEY_SA(SPI_1, KEY_A)/OK · START_SA(SPI_1)/OK"), text);
        Path json = tmp.resolve("d.json");
        Files.writeString(json, new ObjectMapper().writeValueAsString(d.toJson()));
        Map<?, ?> back = new ObjectMapper().readValue(json.toFile(), Map.class);
        assertEquals(4, back.get("divergences"));
        assertEquals(Boolean.FALSE, back.get("equivalent"));
        assertEquals(3, ((List<?>) back.get("groups")).size());
    }

    @Test
    void sharedAlphabetOnlyAndPartialModels() throws Exception {
        CompactMealy<String, String> a = reference();
        List<String> wider = List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)", "PING");
        CompactMealy<String, String> b = ModelIO.relabelInputs(a, CORE, s -> s); // same model, declared over the same alphabet
        ModelDiff d = ModelDiff.of("a", a, CORE, "b", b, wider);
        assertEquals(CORE, d.shared());
        assertEquals(List.of("PING"), d.onlyCand());
        assertTrue(d.equivalent());
    }

    private static List<String> append(List<String> prefix, String input) {
        List<String> w = new java.util.ArrayList<>(prefix);
        w.add(input);
        return w;
    }
}
