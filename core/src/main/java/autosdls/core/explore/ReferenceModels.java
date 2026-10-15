package autosdls.core.explore;

import java.io.IOException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import autosdls.core.config.RunConfig;
import autosdls.core.report.ModelDiff;
import autosdls.core.report.RunIdentity;
import autosdls.core.validate.ValidationScope;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;

/**
 * Previously learned models R challenge every new hypothesis H (notes/improvements.md item 4):
 * the words on which R and H first disagree over their shared inputs, and R's characterizing
 * set after every recorded history of H. Only words cross models — state ids never do — and
 * every word runs fresh on the SUT; R never answers a membership query. A probe that the SUT
 * answers as R predicted refines H; one it answers as H predicted is a historical disagreement.
 */
public final class ReferenceModels implements ExplorationStrategy {

    public static final String ID = "reference_models";

    /** How the fresh SUT answer relates to the two predictions (improvements.md item 4 table). */
    public enum Agreement { MATCHES_REFERENCE, MATCHES_HYPOTHESIS, NEITHER, UNSTABLE }

    public record Reference(String id, CompactMealy<String, String> model, List<String> inputs, Map<String, Object> metadata) {
        public Reference {
            inputs = List.copyOf(inputs);
            metadata = java.util.Collections.unmodifiableMap(new LinkedHashMap<>(metadata)); // values may be null
        }
    }

    private final List<Reference> references;

    public ReferenceModels(List<Reference> references) {
        if (references.isEmpty()) throw new IllegalArgumentException(ID + " needs at least one reference model");
        this.references = List.copyOf(references);
    }

    /**
     * Loads each configured model with its run context. Like a discovery {@code compare} source,
     * a reference needs a context whose adapter, status mapping and initial states match the
     * target; build differences are recorded, not rejected.
     */
    public static List<Reference> load(List<RunConfig.Exploration.ReferenceModel> specs, String adapter,
                                       Map<Integer, String> codeToOutput, String defaultOutput,
                                       Map<String, String> initialStates, Map<String, Object> identity) throws IOException {
        List<Reference> out = new ArrayList<>();
        for (var spec : specs) {
            Path context = spec.context() == null ? null : Path.of(spec.context()).toAbsolutePath().normalize();
            ValidationScope scope = ValidationScope.load(Path.of(spec.model()).toAbsolutePath().normalize(), context);
            List<String> problems = new ArrayList<>(scope.contextProblems());
            if (!scope.hasContext()) problems.add("no _info.json context");
            problems.addAll(scope.comparisonIncompatibilities(adapter, codeToOutput, defaultOutput, initialStates));
            if (!problems.isEmpty()) {
                throw new IllegalArgumentException("exploration.reference_models " + spec.id() + ": " + problems);
            }
            Map<String, Object> metadata = new LinkedHashMap<>(scope.toJson());
            metadata.put("id", spec.id());
            Object recorded = scope.info().getOrDefault("identity", RunIdentity.UNKNOWN);
            metadata.put("recorded_identity", recorded);
            if (recorded instanceof Map<?, ?> prior && identity != null) {
                metadata.put("identity_differences", RunIdentity.buildDifferences(prior, identity));
            }
            out.add(new Reference(spec.id(), scope.mealy(), scope.inputs(), metadata));
        }
        return out;
    }

    public List<Reference> references() {
        return references;
    }

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Iterator<Probe> probes(HypothesisContext ctx) {
        List<Iterator<Probe>> lanes = new ArrayList<>();
        for (Reference r : references) {
            lanes.add(disagreements(r, ctx));
            lanes.add(suffixes(r, ctx));
        }
        return ctx.metered(ID, LazyIterators.roundRobin(lanes));
    }

    /** {@code prefix · input} for every first disagreement on which R actually predicts an output. */
    private static Iterator<Probe> disagreements(Reference r, HypothesisContext ctx) {
        String strategy = origin(r);
        List<Probe> out = new ArrayList<>();
        for (ModelDiff.Group g : ModelDiff.of(r.id(), r.model(), r.inputs(), "H" + ctx.id(), ctx.hypothesis(), ctx.inputs()).groups()) {
            for (ModelDiff.Difference d : g.differences()) {
                List<String> word = new ArrayList<>(g.prefix());
                word.add(d.input());
                if (predict(r, word) == null) continue; // a missing transition is no prediction
                out.add(new Probe(Word.fromList(word), new ProbeOrigin(strategy, ctx.id(), g.prefix(), List.of(d.input()), null, List.of())));
            }
        }
        return out.iterator();
    }

    /** {@code h · w} for every recorded history h of every hypothesis state and w in R's characterizing set. */
    private static Iterator<Probe> suffixes(Reference r, HypothesisContext ctx) {
        List<String> shared = r.inputs().stream().filter(ctx.inputs()::contains).toList();
        if (r.model().size() < 2 || shared.isEmpty()) return java.util.Collections.emptyIterator();
        List<List<String>> w = Automata.characterizingSet(r.model(), shared).stream().map(Word::asList).toList();
        String strategy = origin(r);
        return LazyIterators.flatMap(w.iterator(), suffix -> LazyIterators.flatMap(LazyIterators.range(ctx.states()), s ->
                ctx.histories(s).stream().map(h -> new Probe(Words.concat(h, suffix),
                        new ProbeOrigin(strategy, ctx.id(), h, suffix, null, List.of()))).iterator()));
    }

    private static String origin(Reference r) {
        return ID + ":" + r.id();
    }

    /** The reference that generated a probe of this strategy, else {@code null}. */
    public Reference referenceOf(ProbeOrigin origin) {
        for (Reference r : references) if (origin(r).equals(origin.strategy())) return r;
        return null;
    }

    /** R's outputs for {@code word}; {@code null} when R has no transition for some step. */
    public static List<String> predict(Reference r, List<String> word) {
        return predict(r.model(), r.inputs(), word);
    }

    public static List<String> predict(CompactMealy<String, String> model, List<String> inputs, List<String> word) {
        Integer state = model.getInitialState();
        List<String> outputs = new ArrayList<>();
        for (String input : word) {
            if (state == null || !inputs.contains(input)) return null;
            var transition = model.getTransition(state, input);
            if (transition == null) return null;
            outputs.add(model.getTransitionOutput(transition));
            state = model.getSuccessor(transition);
        }
        return outputs;
    }

    /**
     * The fresh SUT answer against both predictions over the same executed word. Agreement of R
     * and H says nothing about the SUT; only the observed outputs decide.
     */
    public static Agreement classify(List<String> observed, List<String> reference, List<String> hypothesis) {
        if (observed.equals(reference)) return Agreement.MATCHES_REFERENCE;
        if (observed.equals(hypothesis)) return Agreement.MATCHES_HYPOTHESIS;
        return Agreement.NEITHER;
    }
}
