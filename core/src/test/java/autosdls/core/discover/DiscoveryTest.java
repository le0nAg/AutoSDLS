package autosdls.core.discover;

import static org.junit.jupiter.api.Assertions.*;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import autosdls.core.config.RunConfig;
import autosdls.core.property.OutPattern;
import autosdls.core.property.PropertySpec;
import autosdls.core.validate.SulFactory;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;

class DiscoveryTest {
    @TempDir Path tmp;
    private static final PrintStream QUIET = new PrintStream(java.io.OutputStream.nullOutputStream());

    private static CompactMealy<String, String> counter() {
        var m = new CompactMealy<String, String>(Alphabets.fromList(List.of("tick", "probe")));
        m.addInitialState();
        m.addState();
        m.addState();
        for (int s = 0; s < 3; s++) {
            m.addTransition(s, "tick", Math.min(2, s + 1), "OK");
            m.addTransition(s, "probe", s, s == 2 ? "BAD" : "OK");
        }
        return m;
    }

    private static PropertySpec pattern() {
        return new PropertySpec("PROBE", "PROBE", null, "Probe must not fail", "COMP", "stateless",
                List.of("fixture"), "fixture", null, List.of("probe"), List.of("probe"),
                List.of("q0", "BAD"), "q0", "BAD",
                List.of(new PropertySpec.Transition("q0", "probe", OutPattern.parse("BAD"), "BAD", null)));
    }

    private static DiscoveryRun.Target target() {
        return new DiscoveryRun.Target(List.of("tick", "probe"), Set.of("OK", "BAD"), Map.of(), List.of(), Map.of());
    }

    private DiscoveryRun.Result run(DiscoveryConfig c, List<DiscoveryCorpus.Entry> seeds, String out) throws IOException {
        return DiscoveryRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(counter())), target(), c, 7,
                seeds, List.of(), List.of(pattern()), tmp.resolve(out), false, QUIET);
    }

    @Test
    void repetitionFindsBehaviorAbsentFromEverySeed() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.operators = List.of("repeat");
        c.repetitions = List.of(2);
        c.generations = 1;
        var seed = DiscoveryCorpus.seed(List.of("tick", "probe"), "fixture");
        var baseline = new DiscoveryConfig();
        baseline.generations = 0;
        assertEquals(0, run(baseline, List.of(seed), "baseline").confirmed());
        var result = run(c, List.of(seed), "mutation");
        assertTrue(result.confirmed() > 0);
        String findings = Files.readString(tmp.resolve("mutation/discovery_findings.jsonl"));
        assertTrue(findings.contains("PATTERN"));
        assertTrue(findings.contains("REPRODUCED"));
        var corpus = DiscoveryCorpus.read(tmp.resolve("mutation/discovery_corpus.jsonl"));
        assertTrue(corpus.stream().anyMatch(e -> e.inputs().equals(List.of("tick", "tick", "probe"))
                && e.parents().contains(seed.id()) && e.operator().equals("repeat")));
    }

    @Test
    void matchingGuideDoesNotSuppressBugRecognition() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        var seed = DiscoveryCorpus.seed(List.of("tick", "tick", "probe"), "fixture");
        var guide = new DiscoverySources.Source("old", null, counter(), List.of("tick", "probe"), Map.of(), false);
        var result = DiscoveryRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(counter())), target(), c, 0,
                List.of(seed), List.of(guide), List.of(pattern()), tmp.resolve("matching"), false, QUIET);
        assertTrue(result.confirmed() >= 1);
        assertTrue(Files.readString(tmp.resolve("matching/discovery_findings.jsonl")).contains("PATTERN"));
    }

    @Test
    void rejectsUnsupportedWholeWordWithoutExecutingItsSupportedPrefix() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        var result = run(c, List.of(DiscoveryCorpus.seed(List.of("tick", "unknown", "probe"), "fixture")), "unsupported");
        assertEquals(0, result.executions());
        assertEquals(1, result.excluded());
    }

    @Test
    void generationOnlyNeverStartsTheTarget() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        var result = DiscoveryRun.run(() -> { throw new AssertionError("SUT opened"); }, target(), c, 0,
                List.of(DiscoveryCorpus.seed(List.of("tick"), "fixture")), List.of(), List.of(pattern()),
                tmp.resolve("dry"), true, QUIET);
        assertEquals(0, result.executions());
        assertEquals("GENERATED", result.status());
    }

    @Test
    void configurationRejectsUnknownOperatorsAndPreservesRepetitionOverride() throws IOException {
        Path p = tmp.resolve("run.yaml");
        Files.writeString(p, "discovery:\n  repetitions: [49, 64]\n  operators: [repeat]\n");
        assertEquals(List.of(49, 64), RunConfig.load(p).discovery.repetitions);
        Files.writeString(p, "discovery:\n  operators: [made_up]\n");
        assertThrows(IllegalArgumentException.class, () -> RunConfig.load(p));
    }

    @Test
    void earlyModelDifferenceDoesNotHideLaterPattern() throws IOException {
        var model = counter();
        model.setTransition(0, "tick", 1, "BAD");
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        var source = new DiscoverySources.Source("wrong", null, model, target().inputs(), Map.of(), true);
        var result = DiscoveryRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(counter())), target(), c, 0,
                List.of(DiscoveryCorpus.seed(List.of("tick", "tick", "probe"), "fixture")), List.of(source),
                List.of(pattern()), tmp.resolve("early"), false, QUIET);
        assertTrue(result.confirmed() > 0);
        String findings = Files.readString(tmp.resolve("early/discovery_findings.jsonl"));
        assertTrue(findings.contains("MODEL_DIFFERENCE"));
        assertTrue(findings.contains("PATTERN"));
        assertTrue(Files.readString(tmp.resolve("early/discovery_executions.jsonl"))
                .contains("\"observed_outputs\":[\"OK\",\"OK\",\"BAD\"]"));
    }

    @Test
    void inconsistentFreshReplayKeepsOriginalObservationUnresolved() throws IOException {
        var sessions = new java.util.concurrent.atomic.AtomicInteger();
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        var result = DiscoveryRun.run(SulFactory.of(() -> {
            var model = counter();
            if (sessions.getAndIncrement() > 0) model.setTransition(2, "probe", 2, "OK");
            return new MealySimulatorSUL<>(model);
        }), target(), c, 0, List.of(DiscoveryCorpus.seed(List.of("tick", "tick", "probe"), "fixture")),
                List.of(), List.of(pattern()), tmp.resolve("unstable"), false, QUIET);
        assertEquals(0, result.confirmed());
        assertEquals(1, result.unresolved());
        assertEquals(3, result.executions());
        assertEquals("INCOMPLETE", result.status());
        String records = Files.readString(tmp.resolve("unstable/discovery_findings.jsonl"));
        assertTrue(records.contains("OBSERVED"));
        assertTrue(records.contains("UNRESOLVED"));
    }

    @Test
    void corpusReimportPreservesLineageAndCannotOverwriteRun() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.operators = List.of("repeat");
        c.repetitions = List.of(2);
        c.generations = 1;
        run(c, List.of(DiscoveryCorpus.seed(List.of("tick", "probe"), "fixture")), "first");
        Path corpus = tmp.resolve("first/discovery_corpus.jsonl");
        String before = Files.readString(corpus);
        c.generations = 0;
        var imported = DiscoveryCorpus.read(corpus);
        var result = run(c, imported, "second");
        assertTrue(result.confirmed() > 0);
        assertEquals(before, Files.readString(corpus));
        assertThrows(IllegalArgumentException.class, () -> run(c, imported, "first"));
    }

    @Test
    void largeRepetitionsAndMultipleGenerationsAreActuallyGenerated() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.operators = List.of("repeat");
        c.repetitions = List.of(49, 64);
        c.generations = 1;
        DiscoveryRun.run(() -> { throw new AssertionError(); }, target(), c, 0,
                List.of(DiscoveryCorpus.seed(List.of("tick", "probe"), "fixture")), List.of(), List.of(),
                tmp.resolve("large"), true, QUIET);
        var corpus = DiscoveryCorpus.read(tmp.resolve("large/discovery_corpus.jsonl"));
        assertTrue(corpus.stream().anyMatch(e -> e.inputs().size() == 65 && e.inputs().getLast().equals("probe")
                && e.inputs().subList(0, 64).stream().allMatch("tick"::equals)));
        c.repetitions = List.of(2);
        c.generations = 2;
        DiscoveryRun.run(() -> { throw new AssertionError(); }, target(), c, 0,
                List.of(DiscoveryCorpus.seed(List.of("tick"), "fixture")), List.of(), List.of(),
                tmp.resolve("generations"), true, QUIET);
        assertTrue(DiscoveryCorpus.read(tmp.resolve("generations/discovery_corpus.jsonl")).stream()
                .anyMatch(e -> e.inputs().size() == 4));
    }

    @Test
    void cliGeneratesAndReplaysThroughTemplateAdapter() throws IOException {
        Path repo = Path.of("..").toAbsolutePath().normalize();
        Path corpus = tmp.resolve("seed.jsonl");
        var json = new com.fasterxml.jackson.databind.ObjectMapper();
        Files.writeString(corpus, json.writeValueAsString(DiscoveryCorpus.seed(
                List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)"), "fixture")) + "\n");
        Path config = tmp.resolve("cli.yaml");
        Files.writeString(config, "alphabet: " + repo.resolve("catalogue/alphabet.yaml")
                + "\nbatches: [core]\ncheck:\n  properties: " + repo.resolve("catalogue/properties")
                + "\ndiscovery:\n  corpora: [" + corpus + "]\n  generations: 0\n");
        int code = new picocli.CommandLine(new autosdls.core.cli.AutoSdls()).execute("discover", "-c", config.toString(),
                "--adapter", repo.resolve("adapters/template").toString(), "-o", tmp.resolve("cli").toString());
        assertEquals(0, code);
        var result = json.readTree(tmp.resolve("cli/discovery_result.json").toFile());
        assertEquals(1, result.path("executions").asInt());
        assertEquals(2, result.path("physicalSymbols").asInt());
        assertTrue(Files.readString(tmp.resolve("cli/discovery_trace.log")).contains("STATUS"));
    }
    private static CompactMealy<String, String> model(int states, Object[]... transitions) {
        var m = new CompactMealy<String, String>(Alphabets.fromList(List.of("tick", "probe")));
        m.addInitialState();
        for (int s = 1; s < states; s++) m.addState();
        for (Object[] t : transitions) m.addTransition((Integer) t[0], (String) t[1], (Integer) t[2], (String) t[3]);
        for (int s = 0; s < states; s++) for (String i : List.of("tick", "probe"))
            if (m.getTransition(s, i) == null) m.addTransition(s, i, s, "OK");
        return m;
    }

    private DiscoveryRun.Result run(DiscoveryConfig c, DiscoveryRun.Target target, List<DiscoveryCorpus.Entry> seeds,
                                    List<DiscoverySources.Source> sources, String out) throws IOException {
        return DiscoveryRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(counter())), target, c, 7,
                seeds, sources, List.of(pattern()), tmp.resolve(out), false, QUIET);
    }

    @Test
    void oldModelSuffixesAfterImportedHistoriesReachWhatModelPathsMiss() throws IOException {
        // the old model saw the failure one tick earlier; its distinguishing suffix still matters
        var old = new DiscoverySources.Source("old", null, model(2, new Object[] {0, "tick", 1, "OK"},
                new Object[] {1, "probe", 1, "BAD"}), List.of("tick", "probe"), Map.of(), false);
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        c.continuationDepth = 0;
        var history = DiscoveryCorpus.seed(List.of("tick", "tick"), "fixture");
        c.suffixSeeds = false;
        assertEquals(0, run(c, target(), List.of(history), List.of(old), "without").confirmed());
        c.suffixSeeds = true;
        assertTrue(run(c, target(), List.of(history), List.of(old), "with").confirmed() > 0);
        assertTrue(DiscoveryCorpus.read(tmp.resolve("with/discovery_corpus.jsonl")).stream().anyMatch(e ->
                e.operator().equals("model_suffix") && e.inputs().equals(List.of("tick", "tick", "probe"))));
    }

    @Test
    void novelParentsAreMutatedFirstAndNoneIsDropped() throws IOException {
        DiscoveryConfig c = new DiscoveryConfig();
        c.operators = List.of("delete");
        c.generations = 1;
        var plain = DiscoveryCorpus.seed(List.of("tick"), "fixture");
        var failing = DiscoveryCorpus.seed(List.of("tick", "tick", "probe"), "fixture");
        run(c, List.of(plain, failing), "novelty");
        var corpus = DiscoveryCorpus.read(tmp.resolve("novelty/discovery_corpus.jsonl"));
        var mutated = corpus.stream().filter(e -> e.operator().equals("delete")).toList();
        assertEquals(List.of(failing.id()), mutated.getFirst().parents());
        assertTrue(mutated.stream().anyMatch(e -> e.parents().equals(List.of(plain.id()))));
        assertTrue(mutated.stream().allMatch(e -> e.schema_version() == 2 && e.context() != null));
        assertTrue(Files.readString(tmp.resolve("novelty/discovery_candidates.jsonl")).contains("\"novelty\""));
    }

    private static Map<String, Object> identity(Map<Integer, String> outputs, String image) {
        Map<String, Object> m = new java.util.LinkedHashMap<>();
        m.put("adapter", "sim");
        m.put("alphabet_sha256", "abc");
        m.put("adapter_outputs", outputs);
        m.put("adapter_default_output", null);
        m.put("adapter_initial", Map.of());
        m.put("policy_env", Map.of());
        m.put("image_id", image);
        m.put("command", "sim");
        return m;
    }

    @Test
    void wordsRecordedUnderOtherBindingsAreExcludedOrExplicitlyTransferred() throws IOException {
        var current = identity(Map.of(0, "OK", 1, "BAD"), "img-1");
        var target = new DiscoveryRun.Target(List.of("tick", "probe"), Set.of("OK", "BAD"), Map.of(), List.of(), current);
        var word = List.of("tick", "tick", "probe");
        var remapped = DiscoveryCorpus.entry(word, "old", List.of(), "seed", Map.of(),
                DiscoveryCorpus.context(identity(Map.of(0, "OK", 1, "FAIL"), "img-1")));
        var rebuilt = DiscoveryCorpus.entry(word, "old", List.of(), "seed", Map.of(),
                DiscoveryCorpus.context(identity(Map.of(0, "OK", 1, "BAD"), "img-0")));
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;

        var excluded = run(c, target, List.of(remapped), List.of(), "excluded");
        assertEquals(1, excluded.excluded());
        assertEquals(0, excluded.executions());
        assertTrue(Files.readString(tmp.resolve("excluded/discovery_candidates.jsonl")).contains("EXCLUDED_INCOMPATIBLE_CONTEXT"));

        c.transfer = true;
        var transferred = run(c, target, List.of(remapped), List.of(), "transfer");
        assertEquals(1, transferred.transferred());
        assertTrue(transferred.confirmed() > 0);
        assertTrue(DiscoveryCorpus.read(tmp.resolve("transfer/discovery_corpus.jsonl")).stream().anyMatch(e ->
                e.operator().equals("transfer") && e.parents().equals(List.of(remapped.id()))
                        && e.context().equals(target.context())));

        c.transfer = false;
        var build = run(c, target, List.of(rebuilt), List.of(), "build");
        assertEquals(0, build.excluded());
        assertTrue(build.confirmed() > 0);
        assertTrue(Files.readString(tmp.resolve("build/discovery_candidates.jsonl")).contains("image_id"));

        var unknown = run(c, target, List.of(DiscoveryCorpus.seed(word, "v1")), List.of(), "unknown");
        assertEquals(1, unknown.unknownContext());
        assertTrue(unknown.confirmed() > 0);
    }

    @Test
    void runsThatDidNotRecordADefaultOutputAreNotADifferentBinding() {
        var current = identity(Map.of(0, "OK", 1, "BAD"), "img-1");
        current.put("adapter_default_output", "BAD");
        var older = identity(Map.of(0, "OK", 1, "BAD"), "img-1");
        older.remove("adapter_default_output");
        var compatibility = DiscoveryCorpus.compare(DiscoveryCorpus.context(current), DiscoveryCorpus.context(older));
        assertTrue(compatibility.binding().isEmpty(), compatibility.binding().toString());
        assertTrue(compatibility.unknown().contains("default_output"));
    }

    @Test
    void versionOneRecordsStayReadableAndUnchanged() throws IOException {
        var v1 = DiscoveryCorpus.seed(List.of("tick"), "fixture");
        String line = new com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString(v1);
        assertFalse(line.contains("context"));
        Path file = tmp.resolve("v1.jsonl");
        Files.writeString(file, line + "\n");
        assertEquals(v1, DiscoveryCorpus.read(file).getFirst());
    }

    @Test
    void splitMutantOfAMergedStateExposesTheHiddenCounter() throws IOException {
        // the old model merged "one tick" and "two ticks"; splitting that state asks whether they differ
        var merged = new DiscoverySources.Source("old", null, model(2, new Object[] {0, "tick", 1, "OK"},
                new Object[] {1, "tick", 1, "OK"}), List.of("tick", "probe"), Map.of(), false);
        DiscoveryConfig c = new DiscoveryConfig();
        c.generations = 0;
        c.continuationDepth = 0;
        c.patternSeeds = false;
        c.suffixSeeds = false;
        assertEquals(0, run(c, target(), List.of(), List.of(merged), "plain").confirmed());
        c.modelMutants.enabled = true;
        assertTrue(run(c, target(), List.of(), List.of(merged), "mutants").confirmed() > 0);
        assertTrue(DiscoveryCorpus.read(tmp.resolve("mutants/discovery_corpus.jsonl")).stream().anyMatch(e ->
                e.operator().equals("model_mutant") && e.inputs().equals(List.of("tick", "tick", "probe"))
                        && e.arguments().get("kind").equals("split")));
        var manifest = new com.fasterxml.jackson.databind.ObjectMapper().readTree(tmp.resolve("mutants/discovery_manifest.json").toFile());
        assertTrue(manifest.path("model_mutants").path("old").path("equivalent").asInt() > 0);
        assertTrue(manifest.path("model_mutants").path("old").path("mutants").asInt() > 0);
    }
}
