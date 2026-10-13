package autosdls.core.validate;

import static autosdls.core.validate.Models.distractors;
import static autosdls.core.validate.Models.mealy;
import static autosdls.core.validate.Models.t;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.function.Function;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import autosdls.core.config.RunConfig;
import autosdls.core.report.ModelIO;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import net.automatalib.automaton.transducer.impl.CompactMealy;

/**
 * Validation strength and cost (notes/improvements.md 5.6): frozen correct and known-wrong
 * candidates of reference fixtures, validated against a simulator of the reference, per suite
 * variant, budget and seed. Ground truth is {@link ModelIO#separatingWord} against the reference —
 * used only to score, never to generate tests. Fixtures marked {@code held_out} were not used to
 * choose the validation defaults; misses there are published, not tuned away.
 *
 * <p>Gate (asserted): no exact candidate ever gets a disagreement, and the default {@code mixed}
 * suite at {@link #GATE_BUDGET} rejects every wrong candidate of the tuned fixtures. A finite
 * suite can accept a wrong candidate it never reaches — single-family variants and held-out
 * fixtures do — so those escapes are reported (column "wrong accepted"), not asserted away.
 *
 * <p>Not part of {@code make test}: run {@code make validate-bench [seeds=N]}; results in
 * {@code core/target/validate-bench/results.{md,json}}.
 */
@Tag("benchmark")
class ValidationBenchmark {

    private static final PrintStream QUIET = new PrintStream(PrintStream.nullOutputStream());
    private static final List<Long> BUDGETS = List.of(10_000L, 100_000L, 1_000_000L);
    private static final long GATE_BUDGET = 1_000_000L;

    @TempDir
    Path tmp;

    record Fixture(String name, boolean heldOut, List<String> inputs, CompactMealy<String, String> reference,
                   Map<String, CompactMealy<String, String>> candidates) {}

    record Variant(String name, boolean fixedCount, Consumer<RunConfig.Validation> setup) {}

    static List<Fixture> fixtures() {
        List<Fixture> out = new ArrayList<>();
        Function<List<String>, Map<String, CompactMealy<String, String>>> oneState = in -> Map.of("one_state", mealy(in, 1));
        List<String> counter = List.of("tick", "probe");
        out.add(fixture("hidden_counter", false, counter, Models.hiddenCounter(counter), offByOne(counter)));
        List<String> counter20 = distractors(counter, 20);
        out.add(fixture("hidden_counter+20", false, counter20, Models.hiddenCounter(counter20), offByOne(counter20)));
        List<String> prep = distractors(List.of("a"), 22);
        out.add(fixture("prepare_then_probe+22", false, prep, Models.prepareThenProbe(prep),
                Map.of("one_state", mealy(prep, 1), "misses_arming", mealy(prep, 2, t(0, "a", 1, "OK")))));
        List<String> cyc = distractors(List.of("a", "b", "p"), 8);
        out.add(fixture("cycle_counter+8", false, cyc, Models.cycleCounter(cyc), oneState.apply(cyc)));
        List<String> tp = List.of("t", "p");
        out.add(fixture("seventh_repetition", false, tp, Models.seventh(tp), oneState.apply(tp)));
        List<String> xab = distractors(List.of("x", "a", "b"), 15);
        out.add(fixture("pair_interaction+15", false, xab, Models.pairInteraction(xab), oneState.apply(xab)));
        List<String> abc = distractors(List.of("a", "b", "c"), 15);
        out.add(fixture("merged_history+15", false, abc, Models.mergedHistory(abc),
                Map.of("one_state", mealy(abc, 1), "merged", mealy(abc, 2, t(0, "a", 1, "OK"), t(0, "b", 1, "OK")))));
        // held out: not used to choose the defaults
        List<String> c12 = distractors(counter, 10);
        out.add(fixture("counter_threshold_12+10", true, c12, threshold(c12, 12), Map.of("one_state", mealy(c12, 1),
                "threshold_11", threshold(c12, 11))));
        List<String> abz = distractors(List.of("a", "b", "z"), 12);
        out.add(fixture("three_step_suffix+12", true, abz, threeStep(abz), Map.of("one_state", mealy(abz, 1))));
        List<String> cyc3 = distractors(List.of("a", "b", "c", "p"), 6);
        out.add(fixture("three_op_cycle+6", true, cyc3, threeOpCycle(cyc3), oneState.apply(cyc3)));
        return out;
    }

    private static Fixture fixture(String name, boolean heldOut, List<String> inputs, CompactMealy<String, String> ref,
                                   Map<String, CompactMealy<String, String>> wrong) {
        Map<String, CompactMealy<String, String>> c = new LinkedHashMap<>();
        c.put("exact", ref);
        c.putAll(wrong);
        return new Fixture(name, heldOut, inputs, ref, c);
    }

    private static Map<String, CompactMealy<String, String>> offByOne(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i <= 7; i++) {
            ts.add(t(i, "tick", Math.min(i + 1, 7), "OK"));
            ts.add(t(i, "probe", i, i == 7 ? "ERROR" : "OK"));
        }
        return Map.of("one_state", mealy(inputs, 1), "threshold_7", mealy(inputs, 8, ts.toArray(Object[][]::new)));
    }

    /** {@code probe} answers ERROR after {@code n} ticks. */
    private static CompactMealy<String, String> threshold(List<String> inputs, int n) {
        List<Object[]> ts = new ArrayList<>();
        for (int i = 0; i <= n; i++) {
            ts.add(t(i, "tick", Math.min(i + 1, n), "OK"));
            ts.add(t(i, "probe", i, i == n ? "ERROR" : "OK"));
        }
        return mealy(inputs, n + 1, ts.toArray(Object[][]::new));
    }

    /** {@code a·b} then any input, then {@code z} answers ERR: a three-step suffix from the initial state. */
    private static CompactMealy<String, String> threeStep(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        ts.add(t(0, "a", 1, "OK"));
        ts.add(t(1, "b", 2, "OK"));
        for (String i : inputs) {
            if (!i.equals("z")) ts.add(t(2, i, 3, "OK"));
        }
        ts.add(t(3, "z", 3, "ERR"));
        return mealy(inputs, 4, ts.toArray(Object[][]::new));
    }

    /** {@code (a·b·c)^2} arms {@code p}: only a three-operation cycle advances the counter. */
    private static CompactMealy<String, String> threeOpCycle(List<String> inputs) {
        List<Object[]> ts = new ArrayList<>();
        for (int k = 0; k <= 2; k++) {
            int s0 = 3 * k;
            ts.add(t(s0, "a", s0 + 1, "OK"));
            ts.add(t(s0 + 1, "b", s0 + 2, "OK"));
            ts.add(t(s0 + 2, "c", 3 * Math.min(k + 1, 2), "OK"));
            ts.add(t(s0, "p", s0, k == 2 ? "ERR" : "OK"));
        }
        return mealy(inputs, 9, ts.toArray(Object[][]::new));
    }

    static List<Variant> variants() {
        return List.of(
                new Variant("legacy_random_500", true, v -> {
                    v.families = List.of("random");
                    v.randomWords = 500;
                    v.randomMinLength = 1;
                    v.randomMaxLength = 20;
                    v.totalSymbols = Math.max(v.totalSymbols, 50_000);
                }),
                new Variant("random_matched", false, v -> {
                    v.families = List.of("random");
                    v.randomWords = (int) Math.min(Integer.MAX_VALUE, (v.totalSymbols - v.preflightSymbols) / 12);
                }),
                new Variant("generic", false, v -> v.families = List.of("generic")),
                new Variant("structured", false, v -> v.families = List.of("structured")),
                new Variant("mixed", false, v -> { }));
    }

    @Test
    void validationStrengthAndCost() throws IOException {
        int seeds = Integer.getInteger("bench.seeds", 20);
        List<Map<String, Object>> rows = new ArrayList<>();
        int n = 0;
        for (Fixture f : fixtures()) {
            for (var c : f.candidates().entrySet()) {
                boolean exact = ModelIO.separatingWord(c.getValue(), f.reference(), f.inputs()) == null;
                for (Variant var : variants()) {
                    for (long budget : var.fixedCount() ? List.of(0L) : BUDGETS) {
                        for (int seed = 1; seed <= seeds; seed++) {
                            RunConfig.Validation v = new RunConfig.Validation();
                            if (budget > 0) v.totalSymbols = budget;
                            v.preflightSymbols = Math.min(v.preflightSymbols, v.totalSymbols / 5);
                            var.setup().accept(v);
                            n++;
                            ValidationScope scope = Models.frozen(tmp.resolve("r" + n), "m", c.getValue(), Map.of());
                            long t0 = System.nanoTime();
                            ValidationRun.Result r = ValidationRun.run(SulFactory.of(() -> new MealySimulatorSUL<>(f.reference())),
                                    scope, v, seed, Map.of(), ValidationRun.Options.none(), tmp.resolve("o" + n), QUIET);
                            Map<String, Object> row = new LinkedHashMap<>();
                            row.put("fixture", f.name());
                            row.put("held_out", f.heldOut());
                            row.put("candidate", c.getKey());
                            row.put("candidate_exact", exact);
                            row.put("variant", var.name());
                            row.put("budget", budget == 0 ? "fixed" : budget);
                            row.put("seed", seed);
                            row.put("outcome", r.outcome().name());
                            row.put("preflight", r.json().get("preflight_status"));
                            row.put("family_status", r.json().get("family_status"));
                            Map<?, ?> costs = (Map<?, ?>) r.json().get("costs");
                            row.put("symbols", costs.get("symbols_total"));
                            row.put("resets", costs.get("resets"));
                            row.put("millis", (System.nanoTime() - t0) / 1_000_000);
                            rows.add(row);
                            deleteTree(tmp.resolve("r" + n));
                            deleteTree(tmp.resolve("o" + n));
                        }
                    }
                }
            }
        }
        Path dir = Path.of("target/validate-bench");
        Files.createDirectories(dir);
        new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValue(dir.resolve("results.json").toFile(),
                Map.of("seeds", seeds, "budgets", BUDGETS, "rows", rows));
        Files.writeString(dir.resolve("results.md"), summary(rows, seeds));

        for (Map<String, Object> row : rows) {
            boolean exact = (Boolean) row.get("candidate_exact");
            String o = (String) row.get("outcome");
            assertTrue(!exact || !o.equals("DISAGREEMENT"), "spurious disagreement on an exact candidate: " + row);
            if (!exact && !(Boolean) row.get("held_out") && row.get("variant").equals("mixed")
                    && Long.valueOf(GATE_BUDGET).equals(row.get("budget"))) {
                assertTrue(o.equals("DISAGREEMENT"), "tuned-set wrong candidate not rejected by the default suite: " + row);
            }
        }
    }

    private static String summary(List<Map<String, Object>> rows, int seeds) {
        StringBuilder md = new StringBuilder("# Validation benchmark\n\n");
        md.append(seeds).append(" seed(s) per cell; simulator SUT; budgets in executed symbols incl. preflight and confirmation. ")
                .append("Wrong = known-incorrect candidate (separating word exists). `legacy_random_500` is fixed-count: its ")
                .append("actual cost is reported, it is not budget-matched. \"wrong accepted\" is an escape: a finite suite that finished ")
                .append("without reaching the distinguishing behaviour. Held-out fixtures were not used to choose the defaults.\n\n");
        md.append("| fixture | held out | candidate | variant | budget | agree | disagree | inconclusive | median symbols | symbols range |\n");
        md.append("|---|---|---|---|---|---|---|---|---|---|\n");
        Map<String, List<Map<String, Object>>> cells = new LinkedHashMap<>();
        for (Map<String, Object> r : rows) {
            String key = r.get("fixture") + "|" + r.get("held_out") + "|" + r.get("candidate") + (Boolean.TRUE.equals(r.get("candidate_exact")) ? "" : " (wrong)")
                    + "|" + r.get("variant") + "|" + r.get("budget");
            cells.computeIfAbsent(key, k -> new ArrayList<>()).add(r);
        }
        cells.forEach((k, rs) -> {
            long agree = rs.stream().filter(r -> r.get("outcome").equals("AGREES_WITHIN_SCOPE")).count();
            long dis = rs.stream().filter(r -> r.get("outcome").equals("DISAGREEMENT")).count();
            long inc = rs.size() - agree - dis;
            List<Long> sym = rs.stream().map(r -> ((Number) r.get("symbols")).longValue()).sorted().toList();
            md.append("| ").append(k.replace("|", " | ")).append(" | ").append(agree).append(" | ").append(dis).append(" | ")
                    .append(inc).append(" | ").append(sym.get(sym.size() / 2)).append(" | ").append(sym.getFirst()).append("–")
                    .append(sym.getLast()).append(" |\n");
        });
        md.append("\n## Totals per variant and budget\n\n");
        md.append("| variant | budget | wrong detected | wrong accepted | wrong inconclusive | exact accepted | exact inconclusive | exact spurious disagreement |\n");
        md.append("|---|---|---|---|---|---|---|---|\n");
        Map<String, List<Map<String, Object>>> byVariant = new LinkedHashMap<>();
        rows.forEach(r -> byVariant.computeIfAbsent(r.get("variant") + " | " + r.get("budget"), k -> new ArrayList<>()).add(r));
        byVariant.forEach((k, rs) -> {
            List<Map<String, Object>> wrong = rs.stream().filter(r -> !(Boolean) r.get("candidate_exact")).toList();
            List<Map<String, Object>> exact = rs.stream().filter(r -> (Boolean) r.get("candidate_exact")).toList();
            md.append("| ").append(k).append(" | ")
                    .append(count(wrong, "DISAGREEMENT")).append("/").append(wrong.size()).append(" | ")
                    .append(count(wrong, "AGREES_WITHIN_SCOPE")).append(" | ")
                    .append(count(wrong, "INCONCLUSIVE")).append(" | ")
                    .append(count(exact, "AGREES_WITHIN_SCOPE")).append("/").append(exact.size()).append(" | ")
                    .append(count(exact, "INCONCLUSIVE")).append(" | ")
                    .append(count(exact, "DISAGREEMENT")).append(" |\n");
        });
        return md.toString();
    }

    private static long count(List<Map<String, Object>> rows, String outcome) {
        return rows.stream().filter(r -> r.get("outcome").equals(outcome)).count();
    }

    private static void deleteTree(Path p) throws IOException {
        if (!Files.exists(p)) return;
        try (var s = Files.walk(p)) {
            for (Path x : s.sorted(java.util.Comparator.reverseOrder()).toList()) Files.delete(x);
        }
    }
}
