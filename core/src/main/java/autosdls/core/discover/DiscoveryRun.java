package autosdls.core.discover;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.ReadoutSUL;
import autosdls.core.explore.ProbeExecutor;
import autosdls.core.explore.ProbeObservation;
import autosdls.core.explore.ProbeOrigin;
import autosdls.core.explore.ReferenceModels;
import autosdls.core.property.PropertySpec;
import autosdls.core.property.ReadoutInvariants;
import autosdls.core.property.TraceMonitor;
import autosdls.core.validate.SulFactory;
import de.learnlib.sul.SUL;

/** A discovery campaign executes histories independently of a learner or model convergence. */
public final class DiscoveryRun {
    public record Target(List<String> inputs, Set<String> outputs, Map<String, String> initial,
                         List<AdapterDescriptor.Invariant> invariants, Map<String, Object> identity) {
        /** What generated words are proposed under; imported words are compared with it ({@link DiscoveryCorpus#compare}). */
        public Map<String, Object> context() {
            return DiscoveryCorpus.context(identity);
        }
    }
    public record Result(String status, long candidates, long executions, long confirmed, long unresolved,
                         long excluded, long physicalSymbols, long virtualSymbols, String reason,
                         long unknownContext, long transferred) {}
    private record Hit(String kind, String key, Object detail) {}
    private record Execution(ProbeObservation observation, List<Hit> hits) {}

    private final SulFactory factory;
    private final Target target;
    private final DiscoveryConfig config;
    private final List<DiscoverySources.Source> sources;
    private final List<PropertySpec> patterns;
    private final DiscoveryEvidence evidence;
    private final PrintStream log;
    private final Map<String, Object> context;
    private final Set<List<String>> seen = new HashSet<>();
    // novelty signatures over every first execution of the run (confirmations excluded)
    private final Set<List<String>> steps = new HashSet<>();
    private final Set<List<String>> outputSequences = new HashSet<>();
    private final Map<String, Map<String, Integer>> outputsByInput = new HashMap<>();
    private final Map<String, Integer> novelty = new HashMap<>();
    private long candidates, confirmed, unresolved, excluded, unknownContext, transferred;
    private boolean limited;

    private DiscoveryRun(SulFactory factory, Target target, DiscoveryConfig config, List<DiscoverySources.Source> sources,
                         List<PropertySpec> patterns, DiscoveryEvidence evidence, PrintStream log) {
        this.factory = factory;
        this.target = target;
        this.config = config;
        this.sources = sources;
        this.patterns = patterns;
        this.evidence = evidence;
        this.log = log;
        this.context = target.context();
    }

    public static Result run(SulFactory factory, Target target, DiscoveryConfig config, long seed,
                             List<DiscoveryCorpus.Entry> imported, List<DiscoverySources.Source> sources,
                             List<PropertySpec> patterns, Path out, boolean generationOnly, PrintStream log) throws IOException {
        config.validate();
        try (var evidence = new DiscoveryEvidence(out)) {
            var run = new DiscoveryRun(factory, target, config, sources, patterns, evidence, log);
            Map<String, Object> manifest = new LinkedHashMap<>();
            manifest.put("schema_version", 1);
            manifest.put("state", "RUNNING");
            manifest.put("settings", config.describe());
            manifest.put("seed", seed);
            manifest.put("target", target);
            manifest.put("target_context", run.context);
            manifest.put("sources", sources.stream().map(DiscoverySources.Source::metadata).toList());
            manifest.put("patterns", patterns);
            manifest.put("generation_only", generationOnly);
            manifest.put("bounds", "max_candidates applies to proposals per generation, including duplicates/exclusions; max_length prunes mutations before allocation");
            manifest.put("reset_scope", "Each word and confirmation uses a fresh session; cross-history reset equivalence is not established.");
            manifest.put("unsupported_invariants", target.invariants().stream().filter(i -> i.template().equals("reset_equals")).toList());
            evidence.snapshot("discovery_manifest.json", manifest);
            String status;
            String reason = null;
            Map<String, Object> mutants = new LinkedHashMap<>();
            try {
                var seeds = DiscoverySources.seeds(sources, imported, config, target, patterns, mutants);
                if (config.modelMutants.enabled) {
                    mutants.put("qualification", "Mutants are test objectives only; equivalent mutants yield no test "
                            + "and a mutation score is not implementation coverage.");
                    manifest.put("model_mutants", mutants);
                    evidence.snapshot("discovery_manifest.json", manifest);
                }
                var parents = run.consume(seeds, 0, generationOnly);
                for (int generation = 1; generation <= config.generations && !parents.isEmpty(); generation++) {
                    parents = run.consume(DiscoveryMutations.generate(parents, run.novelty, target.inputs(), config,
                            seed + generation, run.context), generation, generationOnly);
                }
                status = generationOnly ? "GENERATED" : run.unresolved > 0 ? "INCOMPLETE" : run.limited ? "LIMITED" : "COMPLETE";
                if (run.candidates == 0) { status = "INCOMPLETE"; reason = "No candidate words supplied or generated"; }
            } catch (RuntimeException e) {
                status = "FAILED";
                reason = e.getClass().getSimpleName() + ": " + e.getMessage();
                log.println("[discover] " + reason);
            }
            Result result = new Result(status, run.candidates, evidence.executions, run.confirmed, run.unresolved,
                    run.excluded, evidence.physical, evidence.virtual, reason, run.unknownContext, run.transferred);
            evidence.snapshot("discovery_result.json", result);
            manifest.put("state", status);
            manifest.put("proposal_limit_reached", run.limited);
            evidence.snapshot("discovery_manifest.json", manifest);
            Files.writeString(out.resolve("discovery_report.md"), "# Discovery campaign\n\nStatus: " + status
                    + "\n\n" + result.candidates() + " proposals; " + result.executions() + " executions including fresh confirmations; "
                    + result.confirmed() + " reproduced findings; " + result.unresolved() + " unresolved; " + result.excluded() + " excluded.\n\n"
                    + "Imported words without a recorded context: " + result.unknownContext() + " (run as ideas, not reproductions); "
                    + "transferred under new bindings: " + result.transferred() + ".\n\n"
                    + "Physical symbols: " + result.physicalSymbols() + "; virtual suffix symbols: " + result.virtualSymbols() + ".\n\n"
                    + "Proposal limit reached: " + run.limited + ". Bounds and source qualifications are in discovery_manifest.json.\n\n"
                    + "COMPLETE means the configured generator finished. No absence-of-bugs or equivalence claim follows. "
                    + "Model differences and availability observations are not proof of a security vulnerability. "
                    + "See discovery_findings.jsonl for each observation and its confirmation executions.\n"
                    + (reason == null ? "" : "\nReason: " + reason + "\n"));
            return result;
        }
    }

    private List<DiscoveryCorpus.Entry> consume(Iterator<DiscoveryCorpus.Entry> proposals, int generation, boolean generationOnly) {
        List<DiscoveryCorpus.Entry> parents = new ArrayList<>();
        int count = 0;
        while (count < config.maxCandidates && proposals.hasNext()) {
            if (Thread.currentThread().isInterrupted()) throw new IllegalStateException("campaign interrupted");
            count++;
            consider(proposals.next(), generation, generationOnly, parents);
        }
        if (proposals.hasNext()) limited = true;
        log.printf("[discover] generation %d: %d proposals, %d usable words, %d reproduced findings%n", generation, count, parents.size(), confirmed);
        return parents;
    }

    /**
     * Context policy first: a word recorded under other symbol bindings is a different experiment —
     * excluded, or with {@code transfer} re-emitted as a new word whose parent is the original. A
     * word without a recorded context runs as an idea; build-only differences are recorded.
     */
    private void consider(DiscoveryCorpus.Entry entry, int generation, boolean generationOnly, List<DiscoveryCorpus.Entry> parents) {
        candidates++;
        evidence.json("corpus", entry);
        Map<String, Object> record = new LinkedHashMap<>();
        record.put("candidate_id", entry.id());
        record.put("generation", generation);
        String disposition = "SELECTED";
        DiscoveryCorpus.Compatibility compatibility = entry.context() == null ? null : DiscoveryCorpus.compare(context, entry.context());
        if (compatibility != null) record.put("context", compatibility.toJson());
        if (compatibility != null && !compatibility.compatible()) {
            disposition = config.transfer ? "TRANSFERRED" : "EXCLUDED_INCOMPATIBLE_CONTEXT";
        } else if (entry.inputs().size() > config.maxLength) disposition = "EXCLUDED_LENGTH";
        else if (!target.inputs().containsAll(entry.inputs())) disposition = "EXCLUDED_UNSUPPORTED_INPUT";
        else if (!seen.add(entry.inputs())) disposition = "DUPLICATE_WORD";
        else if (entry.context() == null) disposition = "SELECTED_UNKNOWN_CONTEXT";
        if (disposition.startsWith("EXCLUDED")) excluded++;
        if (disposition.equals("SELECTED_UNKNOWN_CONTEXT")) unknownContext++;
        if (disposition.startsWith("SELECTED")) {
            int score = generationOnly ? 0 : test(entry);
            if (score >= 0) {
                parents.add(entry);
                novelty.put(entry.id(), score);
                record.put("novelty", score);
            }
        }
        record.put("disposition", disposition);
        evidence.json("candidates", record);
        if (disposition.equals("TRANSFERRED")) {
            transferred++;
            consider(DiscoveryCorpus.entry(entry.inputs(), entry.source(), List.of(entry.id()), "transfer",
                    Map.of("binding_differences", compatibility.binding()), context), generation, generationOnly, parents);
        }
    }

    /** The novelty score of a usable execution, {@code -1} when the word did not complete. */
    private int test(DiscoveryCorpus.Entry candidate) {
        Execution first = execute(candidate, null);
        ProbeObservation observation = first.observation();
        int score = novelty(first);
        if (first.hits().isEmpty()) return complete(observation) ? score : -1;
        for (Hit hit : first.hits()) finding(candidate, observation, hit, "OBSERVED", List.of());
        List<Execution> replays = new ArrayList<>();
        for (int k = 0; k < config.confirmations; k++) replays.add(execute(candidate, observation.id()));
        for (Hit hit : first.hits()) {
            boolean reproduced = !hit.kind().equals("INCOMPLETE") && complete(observation) && replays.stream().allMatch(r ->
                    complete(r.observation()) && r.observation().observed().equals(observation.observed())
                    && r.hits().stream().anyMatch(h -> h.kind().equals(hit.kind()) && h.key().equals(hit.key())));
            if (reproduced) confirmed++; else unresolved++;
            finding(candidate, observation, hit, reproduced ? "REPRODUCED" : "UNRESOLVED",
                    replays.stream().map(r -> r.observation().id()).toList());
        }
        return complete(observation) ? score : -1;
    }

    /**
     * New behavior relative to the run so far: one point per unseen (previous output, input,
     * output) step and for an unseen output sequence, one when some step answered other than that
     * input's most frequent output so far (a rejected operation), ten per recognized hit.
     */
    private int novelty(Execution e) {
        ProbeObservation o = e.observation();
        int score = 0;
        boolean unusual = false;
        String previous = "RESET";
        for (int k = 0; k < o.observed().size(); k++) {
            String input = o.executed().get(k), output = o.observed().get(k);
            if (steps.add(List.of(previous, input, output))) score++;
            Map<String, Integer> counts = outputsByInput.computeIfAbsent(input, x -> new HashMap<>());
            String usual = counts.entrySet().stream().max(Map.Entry.comparingByValue()).map(Map.Entry::getKey).orElse(null);
            if (usual != null && !usual.equals(output)) unusual = true;
            counts.merge(output, 1, Integer::sum);
            previous = output;
        }
        if (outputSequences.add(o.observed())) score++;
        if (unusual) score++;
        score += 10 * (int) e.hits().stream().filter(h -> !h.kind().equals("INCOMPLETE")).count();
        return score;
    }

    private void finding(DiscoveryCorpus.Entry candidate, ProbeObservation observation, Hit hit, String reproduction, List<String> replays) {
        evidence.json("findings", Map.of("candidate_id", candidate.id(), "execution_id", observation.id(),
                "kind", hit.kind(), "key", hit.key(), "detail", hit.detail(), "reproduction", reproduction, "confirmations", replays));
    }

    private static boolean complete(ProbeObservation o) {
        return o.completion() != ProbeObservation.Completion.INCOMPLETE && o.executed().size() == o.requested().size();
    }

    private Execution execute(DiscoveryCorpus.Entry candidate, String replayOf) {
        List<Hit> hits = new ArrayList<>();
        List<Map<String, Object>> readouts = new ArrayList<>();
        try (var session = factory.open()) {
            var sul = observe(session.sul(), hits, readouts);
            var executor = new ProbeExecutor(sul, evidence.sink(session, candidate, readouts), log, "d" + evidence.executions + "-");
            var origin = new ProbeOrigin("discovery:" + candidate.operator(), -1, List.of(), candidate.inputs(), null, List.of());
            ProbeObservation o = executor.execute(candidate.inputs(), origin, null, -1,
                    replayOf == null ? "discovery" : "confirmation", replayOf, false);
            if (!complete(o)) hits.add(new Hit("INCOMPLETE", "execution", o.reason() == null ? "partial word" : o.reason()));
            var outputs = new HashSet<>(target.outputs());
            outputs.addAll(o.observed());
            var trace = new TraceMonitor.Trace(List.of(new TraceMonitor.Query(0, o.executed(), o.observed())), target.inputs(), outputs, o.executed().size());
            var checked = TraceMonitor.check(trace, patterns, target.initial());
            checked.tripped().forEach((name, hit) -> hits.add(new Hit("PATTERN", name, hit)));
            if (o.sinkFrom() >= 0) hits.add(new Hit("AVAILABILITY", o.observed().get(o.sinkFrom()), Map.of("step", o.sinkFrom())));
            for (var source : sources) {
                if (!source.compare()) continue;
                var predicted = predict(source, o.executed());
                if (predicted != null && !predicted.equals(o.observed()))
                    hits.add(new Hit("MODEL_DIFFERENCE", source.id(), Map.of("expected", predicted, "observed", o.observed())));
            }
            return new Execution(o, hits);
        }
    }

    private static List<String> predict(DiscoverySources.Source source, List<String> inputs) {
        return ReferenceModels.predict(source.model(), source.inputs(), inputs);
    }

    private SUL<String, String> observe(SUL<String, String> delegate, List<Hit> hits, List<Map<String, Object>> readouts) {
        if (!(delegate instanceof ReadoutSUL observable)) return delegate;
        var invariants = new ReadoutInvariants(ReadoutInvariants.perQuery(target.invariants()));
        return new SUL<>() {
            int step;
            boolean lost;
            public void pre() { delegate.pre(); step = 0; lost = false; capture(true); }
            public void post() { delegate.post(); }
            public String step(String input) {
                String output = delegate.step(input);
                step++;
                lost |= PropertySpec.isLostOutput(output);
                if (!lost) capture(false);
                return output;
            }
            private void capture(boolean reset) {
                Map<String, String> values = Map.copyOf(observable.readout());
                readouts.add(Map.of("step", step, "values", values));
                var violations = reset ? invariants.atReset(values) : invariants.atStep(values);
                for (var violation : violations) hits.add(new Hit("INVARIANT", violation.id(), violation));
            }
        };
    }
}
