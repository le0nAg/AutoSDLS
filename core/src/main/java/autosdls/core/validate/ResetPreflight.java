package autosdls.core.validate;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import autosdls.adapter.AdapterException;
import autosdls.adapter.ResetObservationCheck;
import autosdls.core.config.RunConfig;
import autosdls.core.explore.ProbeExecutor;
import autosdls.core.explore.ProbeObservation;
import autosdls.core.ltsmin.StateLabels;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;

/**
 * Reset and repeatability preflight. For every continuation {@code c}, a baseline is taken as the
 * first query of a fresh SUT instance. Then, in the long-lived validation session, each history
 * {@code H} is driven and {@code c} is run after the reset that follows — {@code repeats} times.
 * A continuation that consistently differs from its baseline is a reset leak ({@code FAILED});
 * one that varies across repeats is {@code INCONSISTENT} (no majority vote); a failed execution,
 * a harness restart or a spent preflight budget is {@code INCOMPLETE}. Recovery through a new
 * process never counts as an in-process RESET pass. Equal immediate readouts are not enough: the
 * continuation is what is compared.
 */
final class ResetPreflight {

    enum Status { PASSED, FAILED, INCONSISTENT, INCOMPLETE, SKIPPED }

    record Result(Status status, List<String> reasons, List<Map<String, Object>> checks,
                  List<ResetObservationCheck.Check> readoutChecks, long symbols, long resets, int restarts) {

        Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("status", status.name());
            m.put("reasons", reasons);
            m.put("symbols", symbols);
            m.put("resets", resets);
            m.put("restarts", restarts);
            m.put("checks", checks);
            m.put("readout_checks", readoutChecks == null ? null
                    : readoutChecks.stream().map(c -> Map.of("id", c.id(), "passed", c.passed(), "detail", c.detail())).toList());
            return m;
        }
    }

    private ResetPreflight() {}

    static List<List<String>> histories(CompactMealy<String, String> model, List<String> inputs, RunConfig.Validation v) {
        LinkedHashSet<List<String>> out = new LinkedHashSet<>(v.preflightHistories);
        StateLabels.accessSequences(model, inputs).values().stream()
                .filter(a -> !a.isEmpty()).sorted(Comparator.comparingInt(List::size)).forEach(out::add);
        if (v.preflightRepeatLength > 0) {
            for (String i : inputs) {
                List<String> h = new ArrayList<>();
                for (int k = 0; k < v.preflightRepeatLength; k++) h.add(i);
                out.add(h);
            }
        }
        return out.stream().limit(Math.max(v.preflightMaxHistories, v.preflightHistories.size())).toList();
    }

    static List<List<String>> continuations(CompactMealy<String, String> model, List<String> inputs, RunConfig.Validation v) {
        LinkedHashSet<List<String>> out = new LinkedHashSet<>();
        inputs.forEach(i -> out.add(List.of(i)));
        if (model.size() > 1) {
            Automata.characterizingSet(model, inputs).stream().map(Word::asList).filter(w -> !w.isEmpty())
                    .sorted(Comparator.comparingInt(List::size)).forEach(out::add);
        }
        // spread the cap over the single inputs and the longer separating words
        List<List<String>> all = new ArrayList<>(out);
        if (all.size() <= v.preflightMaxContinuations) return all;
        List<List<String>> singles = all.stream().filter(w -> w.size() == 1).toList();
        List<List<String>> longer = all.stream().filter(w -> w.size() > 1).toList();
        List<List<String>> chosen = new ArrayList<>();
        int s = 0, l = 0;
        while (chosen.size() < v.preflightMaxContinuations && (s < singles.size() || l < longer.size())) {
            if (l < longer.size() && (chosen.size() % 2 == 1 || s >= singles.size())) chosen.add(longer.get(l++));
            else if (s < singles.size()) chosen.add(singles.get(s++));
        }
        return chosen;
    }

    static Result run(SulFactory.Session main, ProbeExecutor exec, SulFactory factory, EvidenceRecorder recorder,
                      CompactMealy<String, String> model, List<String> inputs, RunConfig.Validation v, PrintStream log) {
        if (!v.preflight) {
            return new Result(Status.SKIPPED, List.of("preflight disabled (validation.preflight.enabled: false)"),
                    List.of(), null, 0, 0, 0);
        }
        List<List<String>> histories = histories(model, inputs, v);
        List<List<String>> continuations = continuations(model, inputs, v);
        List<Map<String, Object>> checks = new ArrayList<>();
        List<String> reasons = new ArrayList<>();
        long symbols = 0;
        long resets = 0;
        int restarts = 0;

        // Baselines: each continuation as the first query of a fresh instance.
        List<List<String>> baseline = new ArrayList<>();
        int b = 0;
        for (List<String> c : continuations) {
            b++;
            if (symbols + c.size() > v.preflightSymbols) {
                reasons.add("preflight budget (" + v.preflightSymbols + " symbols) spent before all baselines");
                return new Result(Status.INCOMPLETE, reasons, checks, null, symbols, resets, restarts);
            }
            try (SulFactory.Session fresh = factory.open()) {
                ProbeExecutor be = new ProbeExecutor(fresh.sul(), recorder.sink(fresh.traceLog()), log, "b" + b + "-");
                ProbeObservation o = be.execute(c, null, model, 0, "preflight_baseline", null, false);
                symbols += be.symbols();
                resets += be.resets();
                if (o.completion() == ProbeObservation.Completion.INCOMPLETE) {
                    reasons.add("baseline " + c + " incomplete: " + o.reason());
                    return new Result(Status.INCOMPLETE, reasons, checks, null, symbols, resets, restarts);
                }
                baseline.add(o.observed());
            } catch (AdapterException e) {
                reasons.add("baseline " + c + " aborted: " + e.getMessage());
                return new Result(Status.INCOMPLETE, reasons, checks, null, symbols, resets, restarts);
            }
        }

        // In-process: drive H, reset, run c; compare with the fresh baseline.
        boolean leak = false;
        boolean inconsistent = false;
        boolean incomplete = false;
        outer:
        for (List<String> h : histories) {
            for (int ci = 0; ci < continuations.size(); ci++) {
                List<String> c = continuations.get(ci);
                Map<String, Object> check = new LinkedHashMap<>();
                check.put("history", h);
                check.put("continuation", c);
                check.put("baseline", baseline.get(ci));
                List<List<String>> seen = new ArrayList<>();
                List<String> executions = new ArrayList<>();
                String verdict = null;
                for (int r = 0; r < v.preflightRepeats; r++) {
                    if (symbols + h.size() + c.size() > v.preflightSymbols) {
                        reasons.add("preflight budget (" + v.preflightSymbols + " symbols) spent after " + checks.size() + " check(s)");
                        incomplete = true;
                        if (!seen.isEmpty()) {
                            check.put("verdict", "INCOMPLETE");
                            check.put("executions", executions);
                            checks.add(check);
                        }
                        break outer;
                    }
                    int restartsBefore = main.restarts();
                    long s0 = exec.symbols();
                    long r0 = exec.resets();
                    ProbeObservation oh = exec.execute(h, null, model, 0, "preflight", null, false);
                    ProbeObservation oc = oh.completion() == ProbeObservation.Completion.INCOMPLETE ? null
                            : exec.execute(c, null, model, 0, "preflight", null, false);
                    symbols += exec.symbols() - s0;
                    resets += exec.resets() - r0;
                    executions.add(oh.id());
                    if (oc != null) executions.add(oc.id());
                    int restarted = main.restarts() - restartsBefore;
                    restarts += restarted;
                    if (oc == null || oc.completion() == ProbeObservation.Completion.INCOMPLETE) {
                        verdict = "INCOMPLETE";
                        check.put("reason", oc == null ? oh.reason() : oc.reason());
                        break;
                    }
                    if (restarted > 0) {
                        verdict = "RESTARTED";
                        check.put("reason", "harness restarted during the check; a new process is not an in-process RESET");
                        break;
                    }
                    seen.add(oc.observed());
                }
                if (verdict == null) {
                    boolean stable = seen.stream().distinct().count() == 1;
                    if (!stable) verdict = "INCONSISTENT";
                    else verdict = seen.getFirst().equals(baseline.get(ci)) ? "PASS" : "LEAK";
                }
                check.put("observed", seen);
                check.put("verdict", verdict);
                check.put("executions", executions);
                checks.add(check);
                switch (verdict) {
                    case "LEAK" -> {
                        leak = true;
                        reasons.add("after history " + h + ", continuation " + c + " observed " + seen.getFirst()
                                + " but a fresh instance observed " + baseline.get(ci));
                    }
                    case "INCONSISTENT" -> {
                        inconsistent = true;
                        reasons.add("after history " + h + ", continuation " + c + " varied across repeats: " + seen);
                    }
                    case "INCOMPLETE", "RESTARTED" -> {
                        incomplete = true;
                        reasons.add("check " + h + " · " + c + ": " + check.get("reason"));
                    }
                    default -> { }
                }
                if (incomplete) break outer; // the preflight cannot pass any more; stop spending on it
            }
        }

        List<ResetObservationCheck.Check> readout = null;
        if (!incomplete) {
            List<String> cont = continuations.stream().filter(w -> w.size() > 1).findFirst()
                    .orElse(continuations.isEmpty() ? List.of() : continuations.getFirst());
            try {
                readout = factory.readoutCheck(cont, histories);
            } catch (RuntimeException e) {
                incomplete = true;
                reasons.add("readout check failed to run: " + e.getMessage());
            }
            if (readout != null) {
                for (ResetObservationCheck.Check c : readout) {
                    if (!c.passed()) {
                        leak = true;
                        reasons.add("readout check " + c.id() + ": " + c.detail());
                    }
                }
            }
        }
        Status status = leak ? Status.FAILED : inconsistent ? Status.INCONSISTENT : incomplete ? Status.INCOMPLETE : Status.PASSED;
        log.println("[validate] preflight " + status + ": " + checks.size() + " check(s), " + histories.size() + " histories × "
                + continuations.size() + " continuations, " + symbols + " symbols");
        return new Result(status, reasons, checks, readout, symbols, resets, restarts);
    }
}
