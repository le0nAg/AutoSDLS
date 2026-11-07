package autosdls.core.learn;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.AdapterException;
import autosdls.adapter.AdapterSUL;
import autosdls.adapter.LineProtocolAdapter;
import autosdls.adapter.ReadoutSUL;
import autosdls.adapter.TraceLog;
import autosdls.core.alphabet.AlphabetLoader;
import autosdls.core.alphabet.LearnAlphabet;
import autosdls.core.config.RunConfig;
import autosdls.core.explore.ExplorationOracle;
import autosdls.core.explore.ReferenceModels;
import autosdls.core.explore.JsonlEvidenceSink;
import autosdls.core.ltsmin.LtsminCheck;
import autosdls.core.ltsmin.LtsminClause;
import autosdls.core.ltsmin.StateLabels;
import autosdls.core.property.CheckReport;
import autosdls.core.property.Finding;
import autosdls.core.property.PropertyCatalogue;
import autosdls.core.property.PropertyChecker;
import autosdls.core.property.PropertyOracles;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.RuntimeMonitor;
import autosdls.core.property.Verdict;
import autosdls.core.report.ReportGenerator;
import autosdls.core.report.RunOutput;
import autosdls.core.report.RunOutcome;
import de.learnlib.algorithm.LearningAlgorithm.MealyLearner;
import de.learnlib.filter.cache.mealy.MealyCaches;
import de.learnlib.filter.statistic.sul.CounterSUL;
import de.learnlib.oracle.EquivalenceOracle;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.oracle.MembershipOracle.MealyMembershipOracle;
import de.learnlib.oracle.equivalence.CExFirstOracle;
import de.learnlib.oracle.equivalence.EQOracleChain;
import de.learnlib.oracle.membership.SULAdaptiveOracle;
import de.learnlib.oracle.membership.SULOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import de.learnlib.util.Experiment.MealyExperiment;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * {@code learn}: adapter → SUL → counters → cache → learner + equivalence oracle → model on disk.
 * The orchestrator (architecture.md T5): the {@code schedule} decides where the property checker
 * sits - after learning ({@code end_only}) or ahead of the conformance oracle on every hypothesis
 * ({@code per_hypothesis}, black-box checking). {@link #learn} is the pipeline over any
 * {@link SUL}; {@link #run} is the adapter-backed entry point.
 */
public final class LearnRun {

    public record Result(MealyMachine<?, String, ?, String> model, Alphabet<String> alphabet,
                         Map<String, Object> stats, LearnAlphabet learnAlphabet,
                         CheckReport report, List<Finding> findings) {}

    private LearnRun() {}

    private static final class ConformanceProgress implements MealyEquivalenceOracle<String, String> {
        private final MealyEquivalenceOracle<String, String> delegate;
        private boolean completed;
        private boolean stopped;
        private int checks;

        private ConformanceProgress(MealyEquivalenceOracle<String, String> delegate) { this.delegate = delegate; }

        @Override
        public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> h,
                                                                      java.util.Collection<? extends String> inputs) {
            completed = false;
            checks++;
            DefaultQuery<String, Word<String>> ce = delegate.findCounterExample(h, inputs);
            completed = ce == null;
            return ce;
        }

        /** Learning died with the adapter: the model of record is the last hypothesis, never conformance-checked to the end. */
        private RunOutcome aborted() {
            return new RunOutcome(RunOutcome.Termination.ADAPTER_ABORTED, false, checks);
        }

        private RunOutcome outcome() {
            return new RunOutcome(stopped ? RunOutcome.Termination.STOP_ON_FIRST
                    : completed ? RunOutcome.Termination.CONFORMANCE_COMPLETED : RunOutcome.Termination.UNKNOWN,
                    completed && !stopped, checks);
        }
    }

    private static <S, T> List<String> outputsSeen(MealyMachine<S, String, T, String> m, Alphabet<String> alphabet) {
        Set<String> seen = new TreeSet<>();
        for (S s : m.getStates()) {
            for (String i : alphabet) {
                T t = m.getTransition(s, i);
                if (t != null) {
                    seen.add(m.getTransitionOutput(t));
                }
            }
        }
        return new ArrayList<>(seen);
    }

    public static Result run(Path adapterDir, RunConfig cfg, Path outDir, String modelName) throws IOException {
        AdapterDescriptor descriptor = AdapterDescriptor.load(adapterDir);
        LearnAlphabet full = AlphabetLoader.load(cfg.alphabet);
        LearnAlphabet selected = full.select(cfg.batches);
        descriptor.validateAgainst(selected.outputs());

        try (LineProtocolAdapter adapter = descriptor.open()) {
            LearnAlphabet usable = selected.restrictToCapabilities(adapter.capabilities());
            if (usable.inputs().isEmpty()) {
                throw new IllegalStateException("adapter '" + adapter.name() + "' supports none of the selected inputs "
                        + selected.inputs() + "; CAPS = " + adapter.capabilities());
            }
            if (usable.inputs().size() < selected.inputs().size()) {
                System.err.println("[autosdls] adapter does not support: "
                        + selected.inputs().stream().filter(s -> !usable.inputs().contains(s)).toList());
            }
            AdapterSUL adapterSul = new AdapterSUL(adapter, descriptor);
            Map<String, Object> extra = new LinkedHashMap<>();
            extra.put("adapter", descriptor.name());
            extra.put("adapter_outputs", descriptor.codeToOutput());
            extra.put("adapter_default_output", descriptor.defaultOutput());
            extra.put("adapter_initial", descriptor.initialStates());
            extra.put("identity", autosdls.core.report.RunIdentity.of(descriptor, adapter.capabilities(),
                    selected.inputs().stream().filter(s -> !usable.inputs().contains(s)).toList(), cfg.alphabet));
            return learn(adapterSul, adapterSul.traceLog(), usable, descriptor.initialStates(), descriptor.readouts(),
                         descriptor.stateReadout(), descriptor.invariants(), cfg, outDir, modelName, extra);
        }
    }

    /**
     * The {@code exploration.reference_models}, checked against the adapter context the run records
     * in {@code extraStats}; a run without that context (simulators) cannot compare old models.
     */
    @SuppressWarnings("unchecked")
    private static List<ReferenceModels.Reference> referenceModels(RunConfig cfg, Map<String, Object> extraStats) throws IOException {
        if (cfg.exploration.referenceModels.isEmpty()) return List.of();
        if (extraStats == null || !(extraStats.get("adapter") instanceof String adapter)
                || !(extraStats.get("adapter_outputs") instanceof Map<?, ?> outputs)) {
            throw new IllegalArgumentException("exploration.reference_models needs an adapter-backed learn run");
        }
        return ReferenceModels.load(cfg.exploration.referenceModels, adapter, (Map<Integer, String>) outputs,
                (String) extraStats.get("adapter_default_output"),
                (Map<String, String>) extraStats.getOrDefault("adapter_initial", Map.of()),
                (Map<String, Object>) extraStats.get("identity"));
    }

    /** {@link #learn} with no adapter readout declared (simulators, tests). */
    public static Result learn(SUL<String, String> sul, TraceLog log, LearnAlphabet usable,
                               Map<String, String> initialStates, RunConfig cfg, Path outDir, String modelName,
                               Map<String, Object> extraStats) throws IOException {
        return learn(sul, log, usable, initialStates, Map.of(), List.of(), List.of(), cfg, outDir, modelName, extraStats);
    }

    /**
     * The learning pipeline over any SUL (the adapter in production, a simulator in tests).
     *
     * @param sul           the system under learning; wrapped in counters and a cache here
     * @param log           the adapter's trace log, or {@code null}
     * @param usable        the run alphabet (inputs already restricted to what the SUL supports)
     * @param initialStates adapter-declared tracker start states per {@code machine}
     * @param readouts      the adapter's {@code readout:} block (machine -> OBSERVE field mapping); sound BBC labels states with it
     * @param stateReadout  the OBSERVE fields sound BBC closes hypotheses under ({@code state_readout:}); empty = all
     * @param invariants    the adapter's {@code invariants:} block (sanity claims over readout fields);
     *                      the per-query runtime monitor evaluates them, one OBSERVE per step, only when non-empty
     * @param extraStats    entries copied into {@code _info.json}
     */
    public static Result learn(SUL<String, String> sul, TraceLog log, LearnAlphabet usable,
                               Map<String, String> initialStates, Map<String, AdapterDescriptor.Readout> readouts,
                               List<String> stateReadout, List<AdapterDescriptor.Invariant> invariants,
                               RunConfig cfg, Path outDir, String modelName,
                               Map<String, Object> extraStats) throws IOException {
        cfg.validate();
        if (cfg.schedule == RunConfig.Schedule.passive) {
            throw new IllegalArgumentException("schedule 'passive' is not a learning schedule: check a recorded trace with `autosdls monitor`");
        }
        if (cfg.soundBbc && cfg.schedule != RunConfig.Schedule.per_hypothesis) {
            System.err.println("[autosdls] sound_bbc checks every hypothesis: schedule per_hypothesis");
            cfg.schedule = RunConfig.Schedule.per_hypothesis;
        }
        if (cfg.soundBbc && !(sul instanceof ReadoutSUL)) {
            throw new IllegalArgumentException("sound_bbc needs a SUL with a readout (OBSERVE); this one has none");
        }
        if (cfg.soundBbc) {
            LtsminCheck.configurePath(null); // before the first AutomataLib class: its settings are read once
        }
        if (log != null && log.streamTarget() == null) {
            log.streamTo(outDir.resolve(modelName + "_trace.log"));   // held whole, it outgrows the heap
        }
        Instant t0 = Instant.now();
        Alphabet<String> alphabet = usable.toAutomataLib();
        List<PropertySpec> catalogue = loadCatalogue(cfg);

        RepeatabilityMeasurement.Result measurement = cfg.repeatMeasurement
                ? RepeatabilityMeasurement.run(sul, usable.inputs(), cfg.seed, outDir, modelName) : null;

        // per_query: the runtime monitor wraps the SUL and steps every catalogue monitor on every
        // executed pair (prompt-runtime-monitor.md Part A); the rest of the pipeline is per_hypothesis.
        boolean perQuery = cfg.schedule == RunConfig.Schedule.per_query;
        RuntimeMonitor runtime = null;
        if (perQuery) {
            if (catalogue == null) {
                throw new IllegalStateException("schedule per_query needs the property catalogue at " + cfg.properties);
            }
            runtime = new RuntimeMonitor(sul, catalogue, usable.inputs(), usable.outputs(), initialStates, invariants, System.err);
            sul = runtime;
        }
        CounterSUL<String, String> counted = new CounterSUL<>(sul);
        MealyMembershipOracle<String, String> fresh = new SULOracle<>(counted);
        MealyMembershipOracle<String, String> cached = MealyCaches.createDAGCache(alphabet, fresh);
        Random random = new Random(cfg.seed);
        MealyLearner<String, String> learner = LearnerFactory.create(cfg.learner, alphabet, cached,
                new SULAdaptiveOracle<>(counted), random);
        MealyEquivalenceOracle<String, String> tester = EqOracleFactory.create(cfg, cached, counted, random);
        RepetitionEQOracle repetition = cfg.repetitions == 0 ? null : new RepetitionEQOracle(counted, fresh, cfg.repetitions);
        // Every hypothesis goes to disk as it is proposed, so a run the SUT kills still has a model.
        HypothesisRecorder recorder = new HypothesisRecorder(outDir, modelName, alphabet, counted, t0);
        // The exploration portfolio (notes/improvements.md item 1) runs ahead of the configured
        // tester on the counted, uncached SUL; its evidence streams next to the model.
        JsonlEvidenceSink evidence = cfg.exploration.enabled ? new JsonlEvidenceSink(outDir.resolve("exploration"), modelName) : null;
        ExplorationOracle exploration = evidence == null ? null
                : new ExplorationOracle(cfg.exploration, ExplorationOracle.strategies(cfg.exploration.strategies,
                        referenceModels(cfg, extraStats)), cfg.seed, counted, evidence, recorder::count, System.err);
        ConformanceProgress conformance = new ConformanceProgress((hyp, ins) -> {
            if (repetition != null) {
                DefaultQuery<String, Word<String>> ce = repetition.findCounterExample(hyp, ins);
                if (ce != null) return ce;
            }
            if (exploration != null) {
                DefaultQuery<String, Word<String>> ce = exploration.findCounterExample(hyp, ins);
                if (ce != null) return ce;
            }
            return tester.findCounterExample(hyp, ins);
        });

        // per_hypothesis: black-box checking - the property oracles run first on every hypothesis
        // (EQOracleChain(CExFirstOracle(properties), conformance), notes/refactoring-plan.md).
        PropertyOracles.Built bbc = null;
        StateEquivalenceOracle closure = null;
        ReadoutLassoOracle readoutLtl = null;
        Map<String, List<LtsminClause>> clauses = null;
        EquivalenceOracle<? super MealyMachine<?, String, ?, String>, String, Word<String>> eq = conformance;
        if (cfg.schedule == RunConfig.Schedule.per_hypothesis || perQuery) {
            if (catalogue == null) {
                throw new IllegalStateException("schedule " + cfg.schedule + " needs the property catalogue at " + cfg.properties);
            }
            bbc = PropertyOracles.build(catalogue, usable.inputs(), usable.outputs(), initialStates, fresh);
            PropertyOracles.Built built = bbc;
            RuntimeMonitor rt = runtime;
            CExFirstOracle<MealyMachine<?, String, ?, String>, String, Word<String>> properties = new CExFirstOracle<>(built.oracles());
            EquivalenceOracle<MealyMachine<?, String, ?, String>, String, Word<String>> tail = (hyp, ins) -> {
                if (cfg.stopOnFirst && (built.anyDisproved() || (rt != null && rt.anyConfirmed()))) {
                    conformance.stopped = true;
                    return null;
                }
                return conformance.findCounterExample(hyp, ins);
            };
            List<EquivalenceOracle<? super MealyMachine<?, String, ?, String>, String, Word<String>>> chain = new ArrayList<>();
            if (runtime != null) {
                chain.add(runtime.confirmOracle(fresh));
            }
            chain.add(properties);
            if (cfg.soundBbc) {
                // Readout closure is diagnostic: observation sufficiency is not established by consistency.
                ReadoutSUL observed = (ReadoutSUL) sul;
                if (LtsminCheck.installed()) {
                    clauses = LtsminClause.load(cfg.properties);
                    readoutLtl = new ReadoutLassoOracle(counted, observed, readouts, catalogue, clauses, cfg.unfolds, System.err);
                    chain.add(readoutLtl);
                } else {
                    System.err.println("[autosdls] sound_bbc: LTSmin not found, the readout LTL step is skipped");
                }
                closure = new StateEquivalenceOracle(counted, observed, stateReadout, cfg.maxReadouts);
                StateEquivalenceOracle se = closure;
                EquivalenceOracle<MealyMachine<?, String, ?, String>, String, Word<String>> bounded = tail;
                chain.add(se);
                chain.add((hyp, ins) -> {
                    if (!se.closed(hyp)) {
                        System.err.println("[sound-bbc] readout closure: " + se.last().status() + " - " + se.last().detail());
                    }
                    return bounded.findCounterExample(hyp, ins);
                });
            } else {
                chain.add(tail);
            }
            eq = new EQOracleChain<>(chain);
        }

        List<EquivalenceOracle<? super MealyMachine<?, String, ?, String>, String, Word<String>>> recorded = new ArrayList<>();
        recorded.add(recorder);
        recorded.add(eq);
        eq = new EQOracleChain<>(recorded);

        MealyExperiment<String, String> exp = new MealyExperiment<>(learner, eq, alphabet);
        exp.setProfile(true);
        exp.setLogModels(false);
        MealyMachine<?, String, ?, String> model;
        String aborted = null;
        try {
            exp.run();
            model = exp.getFinalHypothesis();
        } catch (AdapterException e) {
            if (recorder.last() == null) throw e;
            aborted = e.getMessage() + (e.getCause() == null ? "" : ": " + e.getCause().getMessage());
            System.err.println("[autosdls] learning aborted after H" + recorder.count() + " (" + aborted
                    + "); the last hypothesis is written as a partial model");
            model = recorder.last();
        } finally {
            if (evidence != null) evidence.close();
        }
        RunOutcome outcome = aborted != null ? conformance.aborted() : conformance.outcome();
        if (exploration != null) outcome = outcome.withExploration(exploration.outcome());
        boolean explorationResolved = exploration == null || exploration.unresolved().isEmpty();
        if (runtime != null && aborted == null) {
            runtime.confirmPending(fresh, model.size());
        }
        long learnResets = counted.getResetCounter().getCount();
        long learnSymbols = counted.getSymbolCounter().getCount();

        // The final model is always checked; a violation found on a model is a candidate until it
        // has been replayed on the SUT (architecture.md §4.2, Checker).
        CheckReport report = null;
        List<Finding> findings = List.of();
        StateLabels finalLabels = aborted != null || readoutLtl == null || readouts.isEmpty() ? null : readoutLtl.label(model, alphabet);
        if (catalogue != null) {
            Set<String> outputs = new TreeSet<>(usable.outputs());
            outputs.addAll(outputsSeen(model, alphabet));
            report = PropertyChecker.check(model, alphabet, outputs, catalogue, initialStates);
            if (cfg.confirm) {
                try {
                    confirm(report, fresh);
                } catch (AdapterException e) {
                    if (aborted == null) throw e;
                    System.err.println("[autosdls] partial model: replay confirmation stopped (" + e.getMessage() + ")");
                }
            }
            if (bbc != null) report.mergeEvidence(bbc.findings());
            if (runtime != null) report.mergeEvidence(runtime.findings());
            if (readoutLtl != null) report.mergeEvidence(readoutLtl.findings());
            boolean consistent = report.allFindings().stream().noneMatch(f -> f.reproduction() == Finding.Reproduction.DIFFERED);
            report.qualifyForRun(outcome.finalConformanceCompleted() && consistent && explorationResolved
                    && (measurement == null || measurement.consistent()));
            if (readoutLtl != null) report.markInconclusive(readoutLtl.inconclusive().keySet());
            findings = report.allFindings();
        }

        Map<String, Object> stats = new LinkedHashMap<>();
        if (measurement != null) stats.put("repeatability", measurement.stats());
        if (repetition != null) stats.put("repetition_counterexamples", repetition.counterexamples());
        if (exploration != null) stats.put("exploration", exploration.stats());
        stats.put("learning_rounds", exp.getRounds().getCount());
        stats.put("hypotheses", recorder.count());
        if (aborted != null) {
            stats.put("partial_model", true);
            stats.put("aborted", aborted);
        }
        stats.put("automaton_size", model.size());
        stats.put("resets", learnResets);
        stats.put("symbols", learnSymbols);
        stats.put("resets_total", counted.getResetCounter().getCount());
        stats.put("symbols_total", counted.getSymbolCounter().getCount());
        if (log != null) {
            stats.put("queries_logged", log.queries());
        }
        stats.put("total_time_s", Duration.between(t0, Instant.now()).toMillis() / 1000.0);
        stats.put("inputs", usable.inputs());
        stats.put("outputs_seen", outputsSeen(model, alphabet));
        stats.put("schedule", cfg.schedule.name());
        stats.put("run_outcome", outcome.toJson());
        stats.put("evidence_consistent", findings.stream().noneMatch(f -> f.reproduction() == Finding.Reproduction.DIFFERED)
                && (measurement == null || measurement.consistent()));
        if (report != null) {
            stats.put("property_verdicts", report.summary());
            stats.put("findings", findings.size());
            stats.put("findings_confirmed", findings.stream().filter(Finding::supportsViolation).count());
            stats.put("findings_reproduced", findings.stream().filter(f -> f.evidence() == Finding.Evidence.REPRODUCED).count());
        }
        if (bbc != null) {
            Map<String, Object> b = new LinkedHashMap<>(bbc.stats());
            if (closure != null) {
                StateEquivalenceOracle.Closure last = closure.last();
                b.put("closure", last == null ? null : last.toJson());
                b.put("closure_history", closure.history().stream().map(c -> c.status().name() + "@" + c.states()).toList());
                b.put("sound", false);
                b.put("readout_sufficiency", "UNPROVEN");
            }
            if (readoutLtl != null) {
                b.put("readout_ltl", readoutLtl.stats());
            }
            if (runtime != null) {
                b.put("runtime", runtime.stats());
            }
            stats.put("bbc", b);
            // the final model's readout cross-check (autosdls ltsmin), labelled through the same process
            if (finalLabels != null && readoutLtl.inadequateMachines().isEmpty()) {
                List<LtsminCheck.Result> results = LtsminCheck.run(model, alphabet, finalLabels, catalogue, clauses, report, System.err);
                stats.put("ltsmin", LtsminCheck.toJson(results));
            } else if (finalLabels != null) {
                stats.put("ltsmin_skipped", "missing or inconsistent representative labels: " + readoutLtl.inadequateMachines());
            }
        }
        stats.putAll(extraStats);
        stats.put("config", cfg.describe());
        stats.put("provenance", usable.selectedProvenance());

        RunOutput.write(outDir, modelName, model, alphabet, stats, log, report == null ? null : findings);
        if (report != null) {
            report.print(System.out);
        }
        Path reportFile = ReportGenerator.write(outDir, modelName, catalogue == null ? List.of() : catalogue);
        System.out.println("Run report written to " + reportFile);
        return new Result(model, alphabet, stats, usable, report, findings);
    }

    private static List<PropertySpec> loadCatalogue(RunConfig cfg) throws IOException {
        if (!Files.isDirectory(cfg.properties)) {
            System.err.println("[autosdls] property catalogue not found at " + cfg.properties + " - no property check");
            return null;
        }
        return PropertyCatalogue.load(cfg.properties);
    }

    /** The caller supplies an uncached oracle: matching cached outputs are not a fresh reproduction. */
    static List<Finding> confirm(CheckReport report, MealyMembershipOracle<String, String> oracle) {
        List<Finding> out = new ArrayList<>();
        for (Map.Entry<String, List<Finding>> e : report.findings().entrySet()) {
            if (report.verdict(e.getKey()) != Verdict.VIOLATED) {
                continue;
            }
            List<Finding> confirmed = new ArrayList<>();
            for (Finding f : e.getValue()) {
                DefaultQuery<String, Word<String>> q = new DefaultQuery<>(Word.fromList(f.inputs()));
                oracle.processQuery(q);
                List<String> sut = q.getOutput().asList();
                Finding c = f.notReproduced(sut);
                if (sut.equals(f.outputs())) {
                    Finding observed = f.observed();
                    confirmed.add(observed);
                    report.put(e.getKey(), Verdict.VIOLATED, confirmed);
                    DefaultQuery<String, Word<String>> replay = new DefaultQuery<>(Word.fromList(f.inputs()));
                    oracle.processQuery(replay);
                    List<String> second = replay.getOutput().asList();
                    c = second.equals(sut) ? observed.confirmed(second) : observed.notReproduced(second);
                    confirmed.removeLast();
                }
                confirmed.add(c);
                out.add(c);
            }
            report.put(e.getKey(), Verdict.VIOLATED, confirmed);
        }
        return out;
    }
}
