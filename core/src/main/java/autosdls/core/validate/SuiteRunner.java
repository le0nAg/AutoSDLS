package autosdls.core.validate;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.core.config.RunConfig;
import autosdls.core.explore.Confirmer;
import autosdls.core.explore.ExplorationOracle.Status;
import autosdls.core.explore.Probe;
import autosdls.core.explore.ProbeExecutor;
import autosdls.core.explore.ProbeObservation;
import autosdls.core.property.PropertySpec;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;

/**
 * Runs the suite families against the frozen model under one symbol budget, the scheduling of
 * {@code ExplorationOracle} without refinement: families take turns, each within its quota (a
 * finished family's unspent quota goes to the rest), and a probe runs only when the budget also
 * covers its confirmation replays ({@code |p| · (1 + fresh_replays)}); one that does not fit is
 * parked while up to {@code lookahead} later ones are tried. A mismatch is replayed by
 * {@link Confirmer}: reproduced, it is the disagreement witness (and, with
 * {@code stop_on_disagreement}, ends the suite); inconsistent or unfinished, it is unresolved.
 * A failure mid-suite ends it as {@code INTERRUPTED} with the evidence so far — it is returned,
 * not thrown, so the artifacts are still written.
 */
final class SuiteRunner {

    /** Consecutive incomplete executions (reset or transport failures) after which the suite stops. */
    static final int MAX_CONSECUTIVE_INCOMPLETE = 3;

    static final class Lane {
        final SuiteFamily family;
        long quota;
        long spent;
        long resets;
        int executed;
        int mismatches;
        int duplicates;
        int tooLong;
        int sinkTrimmed;
        int incomplete;
        int skippedOverBudget;
        boolean drained;
        final List<Probe> deferred = new ArrayList<>();
        Status status;

        Lane(SuiteFamily family) {
            this.family = family;
        }

        Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("status", status == null ? null : status.name());
            m.put("declared", family.declared());
            m.put("purpose", family.purpose());
            m.put("probes", executed);
            m.put("symbols", spent);
            m.put("resets", resets);
            m.put("quota", quota);
            m.put("mismatches", mismatches);
            m.put("incomplete", incomplete);
            m.put("duplicates_skipped", duplicates);
            m.put("over_max_query_length", tooLong);
            m.put("trimmed_at_sink", sinkTrimmed);
            m.put("deferred_unrun", deferred.size());
            m.put("skipped_over_budget", skippedOverBudget);
            if (family.context() != null) {
                m.put("generation_steps", family.context().generationSteps());
                m.put("generation_cutoff", family.context().generationCutoffs());
                m.put("truncated", family.context().truncated());
                m.putAll(family.context().notes());
            }
            return m;
        }
    }

    record Result(List<Lane> lanes, Confirmer.Confirmation witness, List<Map<String, Object>> unresolved,
                  String stopReason, long symbols, long resets) {

        Map<String, Status> statuses() {
            Map<String, Status> m = new LinkedHashMap<>();
            lanes.forEach(l -> m.put(l.family.id(), l.status));
            return m;
        }

        Map<String, Object> familiesJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            lanes.forEach(l -> m.put(l.family.id(), l.toJson()));
            return m;
        }
    }

    private final ProbeExecutor exec;
    private final Confirmer confirmer;
    private final EvidenceRecorder recorder;
    private final CompactMealy<String, String> model;
    private final RunConfig.Validation v;
    private final PrintStream log;

    SuiteRunner(ProbeExecutor exec, EvidenceRecorder recorder, CompactMealy<String, String> model, RunConfig.Validation v,
                PrintStream log) {
        this.exec = exec;
        this.confirmer = new Confirmer(exec, v.freshReplays);
        this.recorder = recorder;
        this.model = model;
        this.v = v;
        this.log = log;
    }

    /**
     * @param budget      symbols left for the suite (preflight already deducted)
     * @param resetsSpent resets already spent (preflight), against {@code max_resets}
     * @param startNanos  session start, against {@code max_seconds}
     */
    Result run(List<SuiteFamily> families, long budget, long resetsSpent, long startNanos) {
        List<Lane> lanes = new ArrayList<>();
        double total = 0;
        for (SuiteFamily f : families) total += v.shares.getOrDefault(f.id(), 1.0);
        for (SuiteFamily f : families) {
            Lane l = new Lane(f);
            l.quota = (long) Math.floor(budget * v.shares.getOrDefault(f.id(), 1.0) / total);
            lanes.add(l);
        }
        Set<Word<String>> seen = new HashSet<>();
        List<Map<String, Object>> unresolved = new ArrayList<>();
        Confirmer.Confirmation witness = null;
        String stop = null;
        long spent = 0;
        long s0 = exec.symbols();
        long r0 = exec.resets();
        Lane current = null;
        int incompleteRun = 0;
        try {
            boolean stopAll = false;
            while (!stopAll) {
                boolean progressed = false;
                for (Lane l : lanes) {
                    if (l.status != null) continue;
                    current = l;
                    String limit = limit(resetsSpent + exec.resets() - r0, startNanos);
                    if (limit != null) {
                        stop = limit;
                        stopAll = true;
                        break;
                    }
                    long left = Math.min(l.quota - l.spent, budget - spent);
                    Probe p = take(l, seen, left);
                    if (p == null) {
                        finish(l, l.drained && l.deferred.isEmpty() && l.skippedOverBudget == 0
                                ? (l.family.generationCutoff() ? Status.GENERATION_CUTOFF : Status.FINITE_SUITE_EXHAUSTED)
                                : Status.BUDGET_EXHAUSTED, lanes);
                        continue;
                    }
                    progressed = true;
                    long before = exec.symbols();
                    long resetsBefore = exec.resets();
                    ProbeObservation o = exec.execute(p.inputs().asList(), p.origin(), model, SuiteFamily.MODEL, l.family.purpose(), null);
                    l.executed++;
                    incompleteRun = o.completion() == ProbeObservation.Completion.INCOMPLETE ? incompleteRun + 1 : 0;
                    if (o.completion() == ProbeObservation.Completion.INCOMPLETE) {
                        l.incomplete++;
                        unresolved.add(Map.of("family", l.family.id(), "execution", o.id(), "kind", "INCOMPLETE_PROBE",
                                "reason", String.valueOf(o.reason())));
                        if (incompleteRun >= MAX_CONSECUTIVE_INCOMPLETE) {
                            l.status = Status.INTERRUPTED;
                            stop = MAX_CONSECUTIVE_INCOMPLETE + " consecutive incomplete executions (last: " + o.reason() + ")";
                            stopAll = true;
                        }
                    } else if (o.completion() == ProbeObservation.Completion.MISMATCHED) {
                        l.mismatches++;
                        long budgetLeft = left - o.symbols();
                        long[] used = {0};
                        Confirmer.Confirmation c = confirmer.confirm(o, model, n -> {
                            if (used[0] + n > budgetLeft) return false;
                            used[0] += n;
                            return true;
                        });
                        Map<String, Object> rec = new LinkedHashMap<>(c.toJson());
                        rec.put("family", l.family.id());
                        recorder.counterexample(rec);
                        if (c.outcome() == Confirmer.Outcome.REPRODUCED) {
                            if (witness == null) witness = c;
                            log.println("[validate] " + l.family.id() + ": reproduced disagreement " + o.mismatchPrefix()
                                    + " (SUT " + o.observed().getLast() + ", model " + o.expected().getLast() + ")");
                            if (v.stopOnDisagreement) {
                                l.status = Status.COUNTEREXAMPLE_FOUND;
                                stop = "disagreement";
                                stopAll = true;
                            }
                        } else {
                            rec.put("kind", c.outcome().name());
                            unresolved.add(rec);
                            log.println("[validate] " + l.family.id() + ": mismatch " + o.mismatchPrefix() + " " + c.outcome()
                                    + " (" + c.reason() + "), kept as unresolved evidence");
                        }
                    }
                    long cost = exec.symbols() - before;
                    l.spent += cost;
                    l.resets += exec.resets() - resetsBefore;
                    spent += cost;
                    if (stopAll) break;
                }
                if (!progressed) break;
            }
            for (Lane l : lanes) {
                if (l.status == null) l.status = stop != null && stop.startsWith("max_") ? Status.BUDGET_EXHAUSTED : Status.PREEMPTED;
            }
        } catch (RuntimeException e) {
            if (current != null && current.status == null) current.status = Status.INTERRUPTED;
            for (Lane l : lanes) {
                if (l.status == null) l.status = Status.PREEMPTED;
            }
            stop = "interrupted: " + e.getMessage();
            unresolved.add(Map.of("kind", "INTERRUPTED", "reason", String.valueOf(e.getMessage())));
            log.println("[validate] suite interrupted: " + e.getMessage());
        }
        return new Result(lanes, witness, unresolved, stop, exec.symbols() - s0, exec.resets() - r0);
    }

    private String limit(long resets, long startNanos) {
        if (v.maxResets > 0 && resets >= v.maxResets) return "max_resets (" + v.maxResets + ")";
        if (v.maxSeconds > 0 && (System.nanoTime() - startNanos) / 1_000_000_000L >= v.maxSeconds) {
            return "max_seconds (" + v.maxSeconds + ")";
        }
        return null;
    }

    private long cost(Probe p) {
        return (long) p.inputs().size() * (1 + v.freshReplays);
    }

    private Probe take(Lane l, Set<Word<String>> seen, long left) {
        for (Iterator<Probe> it = l.deferred.iterator(); it.hasNext(); ) {
            Probe d = it.next();
            if (cost(d) <= left) {
                it.remove();
                return d;
            }
        }
        int misses = 0;
        while (true) {
            Probe p = nextProbe(l, seen);
            if (p == null) {
                l.drained = true;
                return null;
            }
            if (cost(p) <= left) return p;
            if (l.deferred.size() < v.lookahead) l.deferred.add(p);
            else l.skippedOverBudget++;
            if (++misses > v.lookahead) return null;
        }
    }

    /** Next probe within {@code max_query_length}, cut after a predicted sink output, not run before in this session. */
    private Probe nextProbe(Lane l, Set<Word<String>> seen) {
        Iterator<Probe> it = l.family.probes();
        while (it.hasNext()) {
            Probe p = it.next();
            Word<String> w = p.inputs();
            if (w.isEmpty()) continue;
            int cut = sinkCut(w);
            if (cut < w.size()) {
                w = w.prefix(cut);
                l.sinkTrimmed++;
            }
            if (w.size() > v.maxQueryLength) {
                l.tooLong++;
                continue;
            }
            if (!seen.add(w)) {
                l.duplicates++;
                continue;
            }
            return w == p.inputs() ? p : new Probe(w, p.origin());
        }
        return null;
    }

    private int sinkCut(Word<String> w) {
        Integer cur = model.getInitialState();
        for (int k = 0; k < w.size() && cur != null; k++) {
            if (PropertySpec.isLostOutput(model.getOutput(cur, w.getSymbol(k)))) return k + 1;
            cur = model.getSuccessor(cur, w.getSymbol(k));
        }
        return w.size();
    }

    private static void finish(Lane l, Status status, List<Lane> lanes) {
        l.status = status;
        long left = l.quota - l.spent;
        List<Lane> open = lanes.stream().filter(x -> x.status == null).toList();
        if (left <= 0 || open.isEmpty()) return;
        for (Lane x : open) x.quota += left / open.size();
        l.quota = l.spent;
    }
}
