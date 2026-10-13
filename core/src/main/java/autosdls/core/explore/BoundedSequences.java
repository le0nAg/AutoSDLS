package autosdls.core.explore;

import java.util.Iterator;
import java.util.List;

/**
 * {@code access(q) · u · c} for every state {@code q}, every word {@code u} of length
 * {@code 0..max_depth} — loops or not — and every continuation {@code c}. Depth is the outer
 * loop, then continuation, then state, so a budget cut still spreads over all states. Experiments
 * are enumerated lazily, one word at a time.
 */
public final class BoundedSequences implements ExplorationStrategy {

    public static final String ID = "bounded_sequences";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Iterator<Probe> probes(HypothesisContext ctx) {
        int depth = ctx.settings().boundedMaxDepth;
        List<List<String>> continuations = ctx.continuations();
        return ctx.metered(ID, LazyIterators.flatMap(LazyIterators.range(depth + 1), d ->
                LazyIterators.flatMap(continuations.iterator(), c ->
                        LazyIterators.flatMap(LazyIterators.range(ctx.states()), s ->
                                LazyIterators.map(Words.all(ctx.inputs(), d), u -> new Probe(Words.concat(ctx.access(s), u, c),
                                        new ProbeOrigin(ID, ctx.id(), ctx.access(s), u, null, c)))))));
    }
}
