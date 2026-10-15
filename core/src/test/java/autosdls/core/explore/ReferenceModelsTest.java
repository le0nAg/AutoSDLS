package autosdls.core.explore;

import static autosdls.core.explore.Fixtures.allOk;
import static autosdls.core.explore.Fixtures.mealy;
import static autosdls.core.explore.Fixtures.settings;
import static autosdls.core.explore.Fixtures.sul;
import static autosdls.core.explore.Fixtures.t;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import autosdls.core.config.RunConfig;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.serialization.dot.GraphDOT;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ReferenceModelsTest {

    private static final PrintStream QUIET = new PrintStream(OutputStream.nullOutputStream());
    private static final List<String> AP = List.of("a", "p");
    private static final List<String> ABP = List.of("a", "b", "p");

    @TempDir Path tmp;

    /** a arms, p then fails: the behavior an old run learned. */
    private static CompactMealy<String, String> armed() {
        return mealy(AP, 2, t(0, "a", 1, "OK"), t(1, "p", 1, "ERR"));
    }

    private static RunConfig.Exploration referenceSettings() {
        RunConfig.Exploration x = settings(ReferenceModels.ID);
        x.referenceModels = List.of(new RunConfig.Exploration.ReferenceModel("old", "unused.dot", null));
        return x;
    }

    private static ExplorationOracle oracle(CompactMealy<String, String> sut, CompactMealy<String, String> reference,
                                            InMemoryEvidenceSink sink) {
        var ref = new ReferenceModels.Reference("old", reference, AP, Map.of());
        return new ExplorationOracle(referenceSettings(), List.of(new ReferenceModels(List.of(ref))), 0, sul(sut), sink, () -> 1, QUIET);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Integer> agreement(ExplorationOracle o) {
        var rounds = (List<Map<String, Object>>) o.stats().get("rounds");
        var st = (Map<String, Map<String, Object>>) rounds.getLast().get("strategies");
        return (Map<String, Integer>) st.get(ReferenceModels.ID).get("reference_agreement");
    }

    @Test
    void oldModelDisagreementThatTheSutConfirmsRefinesTheHypothesis() {
        InMemoryEvidenceSink sink = new InMemoryEvidenceSink();
        ExplorationOracle o = oracle(armed(), armed(), sink);
        var ce = o.findCounterExample(allOk(AP), AP);
        assertNotNull(ce);
        assertEquals(Word.fromSymbols("a", "p"), ce.getInput());
        var record = sink.counterexamples().getLast();
        assertEquals("old", record.get("reference"));
        assertEquals("MATCHES_REFERENCE", record.get("reference_agreement"));
        assertEquals(1, agreement(o).get("MATCHES_REFERENCE"));
    }

    @Test
    void sutSidingWithTheHypothesisIsComparisonEvidenceOnly() {
        InMemoryEvidenceSink sink = new InMemoryEvidenceSink();
        ExplorationOracle o = oracle(allOk(AP), armed(), sink);
        assertNull(o.findCounterExample(allOk(AP), AP));
        assertTrue(sink.counterexamples().isEmpty());
        assertTrue(agreement(o).get("MATCHES_HYPOTHESIS") >= 1);
        assertTrue(o.unresolved().isEmpty());
    }

    @Test
    void characterizingSuffixesFollowEveryHypothesisHistory() {
        // R tells its states apart with p after a; H merged everything; an earlier counterexample
        // a·b left histories of H the old model never reached
        CompactMealy<String, String> r = mealy(ABP, 2, t(0, "a", 1, "OK"), t(1, "p", 1, "ERR"));
        var strategy = new ReferenceModels(List.of(new ReferenceModels.Reference("old", r, ABP, Map.of())));
        var ctx = HypothesisContext.of(1, allOk(ABP), ABP, referenceSettings(),
                List.of(Word.fromSymbols("a", "b")), List.of());
        List<Probe> probes = new ArrayList<>();
        strategy.probes(ctx).forEachRemaining(probes::add);
        assertTrue(probes.stream().anyMatch(p -> p.inputs().asList().equals(List.of("a", "b", "p"))
                && p.origin().experiment().equals(List.of("p")) && p.origin().strategy().equals("reference_models:old")));
        // a fresh answer that neither model predicted is still reported as such
        assertEquals(ReferenceModels.Agreement.NEITHER,
                ReferenceModels.classify(List.of("OK", "ERR", "OK"), ReferenceModels.predict(strategy.references().getFirst(),
                        List.of("a", "b", "p")), List.of("OK", "OK", "OK")));
    }

    @Test
    void strategyWithoutLoadedModelsIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> ExplorationOracle.strategies(List.of(ReferenceModels.ID)));
    }

    private Path bundle(String name, Map<String, Object> outputs, boolean withContext) throws IOException {
        Path dir = Files.createDirectories(tmp.resolve(name));
        CompactMealy<String, String> m = armed();
        try (var w = Files.newBufferedWriter(dir.resolve("m.dot"))) {
            GraphDOT.write(m, m.getInputAlphabet(), w);
        }
        if (withContext) {
            Map<String, Object> info = new LinkedHashMap<>();
            info.put("inputs", AP);
            info.put("adapter", "sim");
            info.put("adapter_outputs", outputs);
            info.put("adapter_initial", Map.of());
            info.put("evidence_consistent", true);
            new ObjectMapper().writeValue(dir.resolve("m_info.json").toFile(), info);
        }
        return dir.resolve("m.dot");
    }

    private static List<ReferenceModels.Reference> load(Path dot) throws IOException {
        return ReferenceModels.load(List.of(new RunConfig.Exploration.ReferenceModel("old", dot.toString(), null)),
                "sim", Map.of(0, "OK", 1, "ERR"), null, Map.of(), null);
    }

    @Test
    void loadingRequiresAComparableContext() throws IOException {
        var refs = load(bundle("ok", Map.of("0", "OK", "1", "ERR"), true));
        assertEquals(1, refs.size());
        assertEquals(java.util.Set.copyOf(AP), java.util.Set.copyOf(refs.getFirst().inputs()));
        assertThrows(IllegalArgumentException.class, () -> load(bundle("mapping", Map.of("0", "OK", "1", "FAIL"), true)));
        assertThrows(IllegalArgumentException.class, () -> load(bundle("bare", Map.of(), false)));
    }
}
