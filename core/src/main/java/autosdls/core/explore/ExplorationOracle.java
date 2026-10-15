package autosdls.core.explore;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.IntSupplier;

import autosdls.core.config.RunConfig;
import autosdls.core.property.PropertySpec;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * The exploration portfolio (notes/improvements.md item 1) as an equivalence oracle, run ahead
 * of the configured conformance tester. Per hypothesis: build a fresh {@link HypothesisContext},
 * then take probes round-robin from every strategy, each within its share of
 * {@code per_hypothesis_symbols} (a finished strategy's unspent share goes to the rest). A probe
 * runs only when the budget also covers its confirmation replays; one that does not fit is parked
 * and up to {@code budget.lookahead} later candidates are tried for one that does, so a long probe
 * early in the order does not end the strategy while cheaper ones remain. The first mismatch that
 * {@link Confirmer} reproduces is returned to the learner at once — refinement invalidates the
 * remaining model-directed work. Inconsistent or unfinished evidence is kept as unresolved; it is
 * never returned as a counterexample and never counts as agreement.
 */
public final class ExplorationOracle implements MealyEquivalenceOracle<String, String> {

    /**
     * {@code GENERATION_CUTOFF}: the strategy's candidates ran out because the generation budget
     * ({@code budget.max_generation_steps}) did, not because its bounded suite was done.
     */
    public enum Status { FINITE_SUITE_EXHAUSTED, BUDGET_EXHAUSTED, GENERATION_CUTOFF, INTERRUPTED, COUNTEREXAMPLE_FOUND, PREEMPTED }

    private static final int MAX_USEFUL = 16;

    private final RunConfig.Exploration settings;
    private final List<ExplorationStrategy> strategies;
    private final ProbeExecutor executor;
    private final Confirmer confirmer;
    private final EvidenceSink sink;
    private final IntSupplier hypothesisId;
    private final PrintStream log;
    private final long seed;
    private final TraceTree traces;
    private final List<Word<String>> usefulCounterexamples = new ArrayList<>();
    private final List<List<String>> usefulSuffixes = new ArrayList<>();
    private final List<Map<String, Object>> rounds = new ArrayList<>();
    private final List<Map<String, Object>> unresolved = new ArrayList<>();
    private int counterexamples;
    private long spent;
    private boolean totalExhausted;

    /**
     * @param sul          the counted, uncached SUL (probes and confirmations must reach the SUT)
     * @param hypothesisId the id of the hypothesis being checked ({@code H<n>} of the recorder)
     */
    public ExplorationOracle(RunConfig.Exploration settings, SUL<String, String> sul, EvidenceSink sink,
                             IntSupplier hypothesisId, PrintStream log) {
        this(settings, 0, sul, sink, hypothesisId, log);
    }

    /** @param seed the run seed; every sampling stream of the strategies derives from it */
    public ExplorationOracle(RunConfig.Exploration settings, long seed, SUL<String, String> sul, EvidenceSink sink,
                             IntSupplier hypothesisId, PrintStream log) {
        this(settings, strategies(settings.strategies), seed, sul, sink, hypothesisId, log);
    }

    ExplorationOracle(RunConfig.Exploration settings, List<ExplorationStrategy> strategies, SUL<String, String> sul,
                      EvidenceSink sink, IntSupplier hypothesisId, PrintStream log) {
        this(settings, strategies, 0, sul, sink, hypothesisId, log);
    }

    /** @param strategies built by {@link #strategies(List, List)} when {@code reference_models} needs loaded models */
    public ExplorationOracle(RunConfig.Exploration settings, List<ExplorationStrategy> strategies, long seed, SUL<String, String> sul,
                             EvidenceSink sink, IntSupplier hypothesisId, PrintStream log) {
        settings.validate();
        this.settings = settings;
        this.strategies = List.copyOf(strategies);
        this.sink = sink;
        this.seed = seed;
        this.traces = strategies.stream().anyMatch(s -> s instanceof TraceFrontier) ? new TraceTree(settings.frontierMaxNodes) : null;
        EvidenceSink recorded = traces == null ? sink : new EvidenceSink() {
            @Override
            public void execution(ProbeObservation o) {
                sink.execution(o);
                traces.add(o);
            }

            @Override
            public void counterexample(Map<String, Object> record) {
                sink.counterexample(record);
            }
        };
        this.executor = new ProbeExecutor(sul, recorded, log);
        this.confirmer = new Confirmer(executor, settings.freshReplays);
        this.hypothesisId = hypothesisId;
        this.log = log;
    }

    /** Strategy instances for the given ids ({@link RunConfig.Exploration#STRATEGIES}). */
    public static List<ExplorationStrategy> strategies(List<String> ids) {
        return strategies(ids, List.of());
    }

    /** As {@link #strategies(List)}; {@code references} feed {@link ReferenceModels} (loaded with {@link ReferenceModels#load}). */
    public static List<ExplorationStrategy> strategies(List<String> ids, List<ReferenceModels.Reference> references) {
        List<ExplorationStrategy> out = new ArrayList<>();
        for (String id : ids) {
            out.add(switch (id) {
                case BoundedSequences.ID -> new BoundedSequences();
                case Cycles.ID -> new Cycles();
                case AlternativeHistories.ID -> new AlternativeHistories();
                case TraceFrontier.ID -> new TraceFrontier();
                case TransitionPairs.ID -> new TransitionPairs();
                case ReferenceModels.ID -> {
                    if (references.isEmpty()) {
                        throw new IllegalArgumentException("exploration strategy reference_models needs loaded reference models "
                                + "(exploration.reference_models, adapter-backed learn runs only)");
                    }
                    yield new ReferenceModels(references);
                }
                default -> throw new IllegalArgumentException("unknown exploration strategy '" + id + "'");
            });
        }
        return out;
    }

    private static final class Lane {
        final ExplorationStrategy strategy;
        Iterator<Probe> probes;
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
        final Map<String, Integer> reference = new LinkedHashMap<>();
        boolean drained;
        boolean totalShort;
        final List<Probe> deferred = new ArrayList<>();
        Status status;

        Lane(ExplorationStrategy strategy) {
            this.strategy = strategy;
        }

        Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("status", status == null ? null : status.name());
            m.put("probes", executed);
            m.put("symbols", spent);
            m.put("resets", resets);
            m.put("mismatches", mismatches);
            m.put("incomplete", incomplete);
            m.put("duplicates_skipped", duplicates);
            m.put("over_max_query_length", tooLong);
            m.put("trimmed_at_sink", sinkTrimmed);
            m.put("deferred_unrun", deferred.size());
            m.put("skipped_over_budget", skippedOverBudget);
            if (strategy instanceof ReferenceModels) m.put("reference_agreement", reference);
            return m;
        }
    }

    @Override
    public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> hypothesis,
                                                                Collection<? extends String> inputs) {
        int id = hypothesisId.getAsInt();
        HypothesisContext ctx = HypothesisContext.of(id, seed, hypothesis, List.copyOf(inputs), settings,
                usefulCounterexamples, usefulSuffixes, traces);
        List<Lane> lanes = new ArrayList<>();
        for (ExplorationStrategy s : strategies) {
            Lane l = new Lane(s);
            l.quota = settings.perHypothesisSymbols / strategies.size();
            lanes.add(l);
        }
        Map<String, Object> round = new LinkedHashMap<>();
        round.put("hypothesis", id);
        round.put("states", ctx.states());
        rounds.add(round);
        Set<Word<String>> seen = new HashSet<>();
        long roundSpent = 0;
        int unresolvedBefore = unresolved.size();
        DefaultQuery<String, Word<String>> found = null;
        Lane current = null;
        try {
            for (Lane l : lanes) l.probes = l.strategy.probes(ctx);
            while (found == null) {
                boolean progressed = false;
                for (Lane l : lanes) {
                    if (l.status != null) continue;
                    current = l;
                    long left = Math.min(l.quota - l.spent, Math.min(settings.perHypothesisSymbols - roundSpent,
                            settings.totalSymbols - spent));
                    Probe p = take(l, ctx, seen, left, settings.totalSymbols - spent);
                    if (p == null) {
                        if (l.drained && l.deferred.isEmpty() && l.skippedOverBudget == 0) {
                            finish(l, ctx.generationCutoff(l.strategy.id()) ? Status.GENERATION_CUTOFF : Status.FINITE_SUITE_EXHAUSTED, lanes);
                        } else {
                            if (l.totalShort) totalExhausted = true;
                            finish(l, Status.BUDGET_EXHAUSTED, lanes);
                        }
                        continue;
                    }
                    progressed = true;
                    long before = executor.symbols();
                    long resetsBefore = executor.resets();
                    ProbeObservation o = executor.execute(p.inputs().asList(), p.origin(), ctx.hypothesis(), id, "exploration", null);
                    l.executed++;
                    ctx.cover(o.executed(), o.firstMismatch() < 0 ? o.executed().size() : o.firstMismatch());
                    ReferenceModels.Reference ref = l.strategy instanceof ReferenceModels rm ? rm.referenceOf(p.origin()) : null;
                    List<String> refPrediction = ref == null ? null : ReferenceModels.predict(ref, o.executed());
                    if (refPrediction != null && o.completion() == ProbeObservation.Completion.MATCHED
                            && !refPrediction.equals(o.observed())) {
                        // R disagreed with H here, and the SUT sided with H: comparison evidence, no refinement
                        l.reference.merge(ReferenceModels.Agreement.MATCHES_HYPOTHESIS.name(), 1, Integer::sum);
                    }
                    if (o.completion() == ProbeObservation.Completion.INCOMPLETE) {
                        l.incomplete++;
                        unresolved.add(Map.of("hypothesis", id, "execution", o.id(), "kind", "INCOMPLETE_PROBE",
                                "reason", String.valueOf(o.reason())));
                    } else if (o.completion() == ProbeObservation.Completion.MISMATCHED) {
                        l.mismatches++;
                        long budgetLeft = left - o.symbols();
                        long[] used = {0};
                        Confirmer.Confirmation c = confirmer.confirm(o, ctx.hypothesis(), n -> {
                            if (used[0] + n > budgetLeft) return false;
                            used[0] += n;
                            return true;
                        });
                        Map<String, Object> record = c.toJson();
                        if (ref != null) {
                            ReferenceModels.Agreement agreement = c.outcome() == Confirmer.Outcome.INCONSISTENT
                                    ? ReferenceModels.Agreement.UNSTABLE
                                    : c.outcome() == Confirmer.Outcome.REPRODUCED && refPrediction != null
                                    ? ReferenceModels.classify(o.observed(), refPrediction, o.expected()) : null;
                            record = new LinkedHashMap<>(record);
                            record.put("reference", ref.id());
                            record.put("reference_prediction", refPrediction);
                            record.put("reference_agreement", agreement == null ? null : agreement.name());
                            if (agreement != null) l.reference.merge(agreement.name(), 1, Integer::sum);
                        }
                        sink.counterexample(record);
                        if (c.outcome() == Confirmer.Outcome.REPRODUCED) {
                            Word<String> word = Word.fromList(o.mismatchPrefix());
                            found = new DefaultQuery<>(Word.epsilon(), word, Word.fromList(o.observed()));
                            l.status = Status.COUNTEREXAMPLE_FOUND;
                            remember(word, p.origin(), o.firstMismatch());
                            round.put("counterexample", record);
                            log.println("[explore] H" + id + ": " + l.strategy.id() + " counterexample " + word
                                    + " (SUT " + o.observed().getLast() + ", hypothesis " + o.expected().getLast() + ")");
                        } else {
                            Map<String, Object> u = new LinkedHashMap<>(record);
                            u.put("kind", c.outcome().name());
                            unresolved.add(u);
                            log.println("[explore] H" + id + ": mismatch " + o.mismatchPrefix() + " " + c.outcome()
                                    + " (" + c.reason() + "), kept as unresolved evidence");
                        }
                    }
                    long cost0 = executor.symbols() - before;
                    l.spent += cost0;
                    l.resets += executor.resets() - resetsBefore;
                    roundSpent += cost0;
                    spent += cost0;
                    if (found != null) break;
                }
                if (!progressed) break;
            }
            for (Lane l : lanes) {
                if (l.status == null) l.status = Status.PREEMPTED;
            }
        } catch (RuntimeException e) {
            if (current != null && current.status == null) current.status = Status.INTERRUPTED;
            for (Lane l : lanes) {
                if (l.status == null) l.status = Status.PREEMPTED;
            }
            round.put("interrupted", e.getMessage());
            throw e;
        } finally {
            Map<String, Object> perStrategy = new LinkedHashMap<>();
            lanes.forEach(l -> perStrategy.put(l.strategy.id(), l.toJson()));
            round.put("strategies", perStrategy);
            round.put("symbols", roundSpent);
            Map<String, Object> coverage = new LinkedHashMap<>();
            coverage.put("covered_transitions", ctx.coveredTransitions());
            coverage.put("hypothesis_transitions", ctx.totalTransitions());
            coverage.put("covered_pairs", ctx.coveredPairs());
            coverage.put("hypothesis_pairs", ctx.totalPairs());
            round.put("coverage", coverage);
            round.put("truncated", new LinkedHashMap<>(ctx.truncated()));
            round.put("truncated_lower_bound", ctx.truncatedLowerBound());
            round.put("generation_steps", ctx.generationSteps());
            round.put("generation_cutoff", ctx.generationCutoffs());
            round.putAll(ctx.notes());
            round.put("unresolved", unresolved.size() - unresolvedBefore);
        }
        if (found != null) counterexamples++;
        return found;
    }

    private long cost(Probe p) {
        return (long) p.inputs().size() * (1 + settings.freshReplays);
    }

    /**
     * The lane's next probe whose worst-case cost (probe plus confirmation replays) fits in
     * {@code left}: a parked probe that now fits first, else the next candidates — parking each one
     * that does not fit (at most {@code lookahead} parked, the rest counted as skipped) — giving up
     * after {@code lookahead + 1} misses. {@code null} when nothing fits or the suite is drained.
     */
    private Probe take(Lane l, HypothesisContext ctx, Set<Word<String>> seen, long left, long totalLeft) {
        for (Iterator<Probe> it = l.deferred.iterator(); it.hasNext(); ) {
            Probe d = it.next();
            if (cost(d) <= left) {
                it.remove();
                return d;
            }
        }
        int misses = 0;
        while (true) {
            Probe p = nextProbe(l, ctx, seen);
            if (p == null) {
                l.drained = true;
                return null;
            }
            long cost = cost(p);
            if (cost <= left) return p;
            l.totalShort = cost > totalLeft;
            if (l.deferred.size() < settings.lookahead) l.deferred.add(p);
            else l.skippedOverBudget++;
            if (++misses > settings.lookahead) return null;
        }
    }

    /**
     * The lane's next probe worth running: within {@code max_query_length}, cut after the first
     * output the hypothesis predicts to be a sink (the adapter answers the rest virtually), and not
     * already run on this hypothesis.
     */
    private Probe nextProbe(Lane l, HypothesisContext ctx, Set<Word<String>> seen) {
        while (l.probes.hasNext()) {
            Probe p = l.probes.next();
            Word<String> w = p.inputs();
            if (w.isEmpty()) continue;
            int cut = sinkCut(ctx, w);
            if (cut < w.size()) {
                w = w.prefix(cut);
                l.sinkTrimmed++;
            }
            if (w.size() > settings.maxQueryLength) {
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

    private static int sinkCut(HypothesisContext ctx, Word<String> w) {
        Integer cur = ctx.hypothesis().getInitialState();
        for (int k = 0; k < w.size() && cur != null; k++) {
            if (PropertySpec.isLostOutput(ctx.hypothesis().getOutput(cur, w.getSymbol(k)))) return k + 1;
            cur = ctx.hypothesis().getSuccessor(cur, w.getSymbol(k));
        }
        return w.size();
    }

    private void finish(Lane l, Status status, List<Lane> lanes) {
        l.status = status;
        long left = l.quota - l.spent;
        List<Lane> open = lanes.stream().filter(x -> x.status == null).toList();
        if (left <= 0 || open.isEmpty()) return;
        for (Lane x : open) x.quota += left / open.size();
        l.quota = l.spent;
    }

    private void remember(Word<String> word, ProbeOrigin origin, int mismatch) {
        usefulCounterexamples.add(word);
        List<String> suffix = new ArrayList<>(origin.continuation());
        if (!suffix.isEmpty() && suffix.size() <= 4) usefulSuffixes.add(suffix);
        int from = Math.max(0, mismatch + 1 - 3);
        List<String> tail = word.asList().subList(from, mismatch + 1);
        usefulSuffixes.add(List.copyOf(tail));
        while (usefulCounterexamples.size() > MAX_USEFUL) usefulCounterexamples.removeFirst();
        while (usefulSuffixes.size() > MAX_USEFUL) usefulSuffixes.removeFirst();
    }

    public int counterexamples() {
        return counterexamples;
    }

    /** Inconsistent confirmations, unfinished confirmations and incomplete probes, across all hypotheses. */
    public List<Map<String, Object>> unresolved() {
        return unresolved;
    }

    public long symbols() {
        return executor.symbols();
    }

    /**
     * True when exploration of the last hypothesis ran every strategy's bounded suite to its end
     * with no unresolved evidence: agreement within the declared bounds, not equivalence.
     */
    @SuppressWarnings("unchecked")
    public boolean finalRoundCompleted() {
        if (rounds.isEmpty()) return false;
        Map<String, Object> last = rounds.getLast();
        Map<String, Map<String, Object>> st = (Map<String, Map<String, Object>>) last.get("strategies");
        return st != null && ((Number) last.getOrDefault("unresolved", 0)).intValue() == 0
                && st.values().stream().allMatch(s -> Status.FINITE_SUITE_EXHAUSTED.name().equals(s.get("status")));
    }

    /** The {@code exploration} block of {@code _info.json}. */
    public Map<String, Object> stats() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("settings", settings.describe());
        m.put("hypotheses_explored", rounds.size());
        m.put("counterexamples", counterexamples);
        m.put("unresolved", unresolved.size());
        m.put("symbols", executor.symbols());
        m.put("resets", executor.resets());
        m.put("total_budget_exhausted", totalExhausted);
        if (traces != null) m.put("trace_tree", traces.toJson());
        m.put("final_round_completed", finalRoundCompleted());
        for (ExplorationStrategy st : strategies) {
            if (st instanceof ReferenceModels rm) {
                m.put("reference_models", rm.references().stream().map(ReferenceModels.Reference::metadata).toList());
            }
        }
        m.put("rounds", rounds);
        m.put("unresolved_evidence", unresolved);
        return m;
    }

    /** Short form for {@code run_outcome}. */
    public Map<String, Object> outcome() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("final_round_completed", finalRoundCompleted());
        m.put("counterexamples", counterexamples);
        m.put("unresolved", unresolved.size());
        return m;
    }
}
