package autosdls.core.explore;

import static autosdls.core.explore.Fixtures.mealy;
import static autosdls.core.explore.Fixtures.t;

import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;

import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.learn.LearnRun;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.util.automaton.Automata;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

/**
 * notes/improvements.md 1.a step 8: matched-budget comparison of the exploration variants on
 * reference fixtures with known blind spots, including large-alphabet variants that exercise the
 * selection caps. Every variant gets the same symbol budgets, learner and (deliberately weak)
 * conformance tester, over several seeds. Reported per run: whether the learned model is
 * behaviourally equivalent to the reference (a separating word, not state counts), confirmed
 * counterexamples, exploration symbols/resets, symbols spent before the final hypothesis, total
 * SUT symbols, generation steps, unresolved evidence, wall time and agreement on held-out random
 * words drawn from a seed disjoint from the run's.
 *
 * <p>Not part of {@code make test}: run {@code make explore-bench} ({@code -Dbench.seeds=N} to
 * change the seed count). Results go to {@code core/target/explore-bench/results.{json,md}}.
 * Results on these fixtures say nothing about coverage of a real implementation.
 */
@Tag("benchmark")
class ExplorationBenchmark {

    private static final ObjectMapper JSON = new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT);
    private static final int HELD_OUT_WORDS = 500;
    private static final int HELD_OUT_MAX_LENGTH = 20;

    record Fixture(String name, List<String> inputs, Supplier<CompactMealy<String, String>> reference) {}

    record Variant(String name, Consumer<RunConfig.Exploration> setup) {}

    // ---- fixtures

    private static List<String> distractors(List<String> core, int n) {
        List<String> out = new ArrayList<>(core);
        for (int i = 1; i <= n; i++) out.add(String.format("d%02d", i));
        return out;
    }

    private static CompactMealy<String, String> hiddenCounter(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i <= 8; i++) {
            ts.add(t(i, "tick", Math.min(i + 1, 8), "OK"));
            ts.add(t(i, "probe", i, i == 8 ? "ERROR" : "OK"));
        }
        return mealy(inputs, 9, ts.toArray(Object[][]::new));
    }

    private static CompactMealy<String, String> prepareThenProbe(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        ts.add(t(0, "a", 1, "OK"));
        for (String i : inputs) {
            ts.add(t(1, i, 2, "OK"));
            ts.add(t(2, i, 2, "ERR"));
        }
        return mealy(inputs, 3, ts.toArray(Object[][]::new));
    }

    private static CompactMealy<String, String> cycleCounter(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int k = 0; k <= 3; k++) {
            int idle = 2 * k;
            int armed = 2 * k + 1;
            ts.add(t(idle, "a", armed, "OK"));
            ts.add(t(armed, "b", 2 * Math.min(k + 1, 3), "OK"));
            ts.add(t(armed, "p", idle, k == 3 ? "ERR" : "OK"));
            ts.add(t(idle, "p", idle, k == 3 ? "ERR" : "OK"));
        }
        return mealy(inputs, 8, ts.toArray(Object[][]::new));
    }

    private static CompactMealy<String, String> seventh(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i < 8; i++) ts.add(t(i, "t", i + 1, "OK"));
        ts.add(t(7, "p", 7, "ERR"));
        return mealy(inputs, 9, ts.toArray(Object[][]::new));
    }

    private static CompactMealy<String, String> pairInteraction(List<String> inputs) {
        return mealy(inputs, 3, t(0, "x", 1, "OK"), t(1, "a", 2, "OK"), t(2, "b", 2, "ERR"));
    }

    private static CompactMealy<String, String> mergedHistory(List<String> inputs) {
        return mealy(inputs, 3, t(0, "a", 1, "OK"), t(0, "b", 2, "OK"), t(2, "c", 2, "ERR"));
    }

    static List<Fixture> fixtures() {
        List<Fixture> out = new ArrayList<>();
        List<String> counter = List.of("tick", "probe");
        out.add(new Fixture("hidden_counter", counter, () -> hiddenCounter(counter)));
        List<String> counter20 = distractors(counter, 20);
        out.add(new Fixture("hidden_counter+20", counter20, () -> hiddenCounter(counter20)));
        List<String> prep = distractors(List.of("a"), 22);
        out.add(new Fixture("prepare_then_probe+22", prep, () -> prepareThenProbe(prep)));
        List<String> cyc = distractors(List.of("a", "b", "p"), 8);
        out.add(new Fixture("cycle_counter+8", cyc, () -> cycleCounter(cyc)));
        List<String> tp = List.of("t", "p");
        out.add(new Fixture("seventh_repetition", tp, () -> seventh(tp)));
        List<String> xab = distractors(List.of("x", "a", "b"), 15);
        out.add(new Fixture("pair_interaction+15", xab, () -> pairInteraction(xab)));
        List<String> abc = distractors(List.of("a", "b", "c"), 15);
        out.add(new Fixture("merged_history+15", abc, () -> mergedHistory(abc)));
        return out;
    }

    // ---- variants: the item-1 baseline, each 1.a step alone, and everything together

    private static void baseline(RunConfig.Exploration x) {
        x.continuationsBalanced = false;
        x.cyclesBalanced = false;
        x.lookahead = 0;
        x.checkpointNeighbors = false;
        x.sampledCheckpoints = 0;
        x.strategies = new ArrayList<>(RunConfig.Exploration.DEFAULT_STRATEGIES);
    }

    static List<Variant> variants() {
        return List.of(
                new Variant("baseline", ExplorationBenchmark::baseline),
                new Variant("1_balanced_continuations", x -> { baseline(x); x.continuationsBalanced = true; }),
                new Variant("2_balanced_cycles", x -> { baseline(x); x.cyclesBalanced = true; }),
                // step 3 (lazy generation) has no toggle: it changes cost, not selection
                new Variant("4_lookahead", x -> { baseline(x); x.lookahead = 32; }),
                new Variant("5_checkpoints", x -> { baseline(x); x.checkpointNeighbors = true; x.sampledCheckpoints = 2; }),
                new Variant("6_trace_frontier", x -> { baseline(x); x.strategies.add(TraceFrontier.ID); }),
                new Variant("7_transition_pairs", x -> { baseline(x); x.strategies.add(TransitionPairs.ID); }),
                new Variant("combined", x -> x.strategies = new ArrayList<>(RunConfig.Exploration.STRATEGIES)));
    }

    // ---- one run

    private static RunConfig config(Path dir, long seed, Variant v) throws IOException {
        Path f = dir.resolve("run.yaml");
        // A deliberately weak tester (transition cover only) so the comparison measures exploration.
        Files.writeString(f, "equivalence:\n  oracle: wmethod\n  max_states: 1\nseed: " + seed + "\n");
        RunConfig c = RunConfig.load(f);
        c.properties = dir.resolve("no-properties");
        c.exploration.enabled = true;
        c.exploration.perHypothesisSymbols = 20_000;
        c.exploration.totalSymbols = 100_000;
        v.setup().accept(c.exploration);
        c.exploration.validate();
        return c;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> run(Fixture fx, Variant v, long seed) throws IOException {
        Path dir = Files.createTempDirectory("explore-bench");
        PrintStream err = System.err;
        PrintStream out = System.out;
        try {
            RunConfig c = config(dir, seed, v);
            CompactMealy<String, String> reference = fx.reference().get();
            var alphabet = new LearnAlphabet(fx.inputs(), List.of("OK", "ERR", "ERROR"), List.of(), Map.of(), Map.of());
            long t0 = System.nanoTime();
            PrintStream quiet = new PrintStream(OutputStream.nullOutputStream());
            System.setErr(quiet);
            System.setOut(quiet);
            LearnRun.Result result;
            try {
                result = LearnRun.learn(new MealySimulatorSUL<>(reference), null, alphabet, Map.of(), c, dir.resolve("run"), "m", Map.of());
            } finally {
                System.setErr(err);
                System.setOut(out);
            }
            long millis = (System.nanoTime() - t0) / 1_000_000;
            Map<String, Object> stats = result.stats();
            Map<String, Object> x = (Map<String, Object>) stats.get("exploration");
            List<Map<String, Object>> rounds = (List<Map<String, Object>>) x.get("rounds");
            long beforeFinal = 0;
            long generation = 0;
            long resets = 0;
            for (int i = 0; i < rounds.size(); i++) {
                Map<String, Object> r = rounds.get(i);
                if (i < rounds.size() - 1) beforeFinal += ((Number) r.get("symbols")).longValue();
                generation += ((Number) r.getOrDefault("generation_steps", 0)).longValue();
            }
            resets = ((Number) x.get("resets")).longValue();
            Map<String, Object> rec = new LinkedHashMap<>();
            rec.put("fixture", fx.name());
            rec.put("variant", v.name());
            rec.put("seed", seed);
            rec.put("exact", Automata.findSeparatingWord(result.model(), reference, fx.inputs()) == null);
            rec.put("states", result.model().size());
            rec.put("reference_states", reference.size());
            rec.put("counterexamples", x.get("counterexamples"));
            rec.put("exploration_symbols", x.get("symbols"));
            rec.put("exploration_resets", resets);
            rec.put("symbols_before_final_hypothesis", beforeFinal);
            rec.put("sut_symbols_total", stats.get("symbols_total"));
            rec.put("sut_resets_total", stats.get("resets_total"));
            rec.put("generation_steps", generation);
            rec.put("unresolved", x.get("unresolved"));
            rec.put("final_round_completed", x.get("final_round_completed"));
            rec.put("held_out_agreement", heldOut(result.model(), reference, fx.inputs(), seed));
            rec.put("millis", millis);
            return rec;
        } finally {
            try (Stream<Path> walk = Files.walk(dir)) {
                walk.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
            }
        }
    }

    /** Share of random words (seed disjoint from the run's) on which model and reference agree. */
    static double heldOut(MealyMachine<?, String, ?, String> model, CompactMealy<String, String> reference,
                          List<String> inputs, long seed) {
        Random r = new Random(seed ^ 0x5DEECE66DL ^ 0xC0FFEEL);
        int agree = 0;
        for (int n = 0; n < HELD_OUT_WORDS; n++) {
            int len = 1 + r.nextInt(HELD_OUT_MAX_LENGTH);
            List<String> w = new ArrayList<>(len);
            for (int i = 0; i < len; i++) w.add(inputs.get(r.nextInt(inputs.size())));
            if (model.computeOutput(w).equals(reference.computeOutput(w))) agree++;
        }
        return agree / (double) HELD_OUT_WORDS;
    }

    // ---- the comparison

    @Test
    void matchedBudgetComparison() throws IOException {
        int seeds = Integer.getInteger("bench.seeds", 5);
        List<Map<String, Object>> records = new ArrayList<>();
        for (Fixture fx : fixtures()) {
            for (Variant v : variants()) {
                for (long seed = 1; seed <= seeds; seed++) {
                    records.add(run(fx, v, seed));
                }
                System.out.println("[bench] " + fx.name() + " / " + v.name() + " done");
            }
        }
        Path out = Path.of("target", "explore-bench");
        Files.createDirectories(out);
        JSON.writeValue(out.resolve("results.json").toFile(), records);
        Files.writeString(out.resolve("results.md"), markdown(records, seeds));
        System.out.println("[bench] results in " + out.toAbsolutePath());
    }

    static String markdown(List<Map<String, Object>> records, int seeds) {
        StringBuilder md = new StringBuilder("# Exploration benchmark (notes/improvements.md 1.a step 8)\n\n");
        md.append("Matched budgets (20k symbols per hypothesis, 100k total), learner TTT, W-method tester with max_states 1, ")
          .append(seeds).append(" seed(s). Medians [min–max] over seeds. `exact` counts seeds whose model has no separating ")
          .append("word against the reference. Held-out: agreement on ").append(HELD_OUT_WORDS)
          .append(" random words from a seed disjoint from the run's. Fixture results only.\n\n");
        md.append("| fixture | variant | exact | states | CEs | explore symbols | before final H | SUT symbols | explore resets | generation | unresolved | held-out | ms |\n")
          .append("|---|---|---|---|---|---|---|---|---|---|---|---|---|\n");
        Map<String, List<Map<String, Object>>> groups = new LinkedHashMap<>();
        for (Map<String, Object> r : records) {
            groups.computeIfAbsent(r.get("fixture") + "\u0000" + r.get("variant"), k -> new ArrayList<>()).add(r);
        }
        for (List<Map<String, Object>> g : groups.values()) {
            long exact = g.stream().filter(r -> Boolean.TRUE.equals(r.get("exact"))).count();
            md.append("| ").append(g.getFirst().get("fixture")).append(" | ").append(g.getFirst().get("variant"))
              .append(" | ").append(exact).append('/').append(g.size())
              .append(" | ").append(summary(g, "states")).append(" (ref ").append(g.getFirst().get("reference_states")).append(')')
              .append(" | ").append(summary(g, "counterexamples"))
              .append(" | ").append(summary(g, "exploration_symbols"))
              .append(" | ").append(summary(g, "symbols_before_final_hypothesis"))
              .append(" | ").append(summary(g, "sut_symbols_total"))
              .append(" | ").append(summary(g, "exploration_resets"))
              .append(" | ").append(summary(g, "generation_steps"))
              .append(" | ").append(g.stream().mapToLong(r -> ((Number) r.get("unresolved")).longValue()).sum())
              .append(" | ").append(summary(g, "held_out_agreement"))
              .append(" | ").append(summary(g, "millis")).append(" |\n");
        }
        return md.toString();
    }

    private static String summary(List<Map<String, Object>> g, String key) {
        double[] v = g.stream().mapToDouble(r -> ((Number) r.get(key)).doubleValue()).sorted().toArray();
        double median = v.length % 2 == 1 ? v[v.length / 2] : (v[v.length / 2 - 1] + v[v.length / 2]) / 2;
        return fmt(median) + (v[0] == v[v.length - 1] ? "" : " [" + fmt(v[0]) + "–" + fmt(v[v.length - 1]) + "]");
    }

    private static String fmt(double d) {
        return d == Math.rint(d) && Math.abs(d) < 1e15 ? String.valueOf((long) d) : String.format("%.3f", d);
    }
}
