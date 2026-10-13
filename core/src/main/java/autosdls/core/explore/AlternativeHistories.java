package autosdls.core.explore;

import java.util.Iterator;
import java.util.List;

/**
 * {@code h · c} for every recorded history {@code h} of a state beyond its shortest access, and
 * every continuation {@code c}: histories the hypothesis merges into one state must agree on what
 * follows. Histories are recomputed from each new hypothesis ({@link HypothesisContext}).
 */
public final class AlternativeHistories implements ExplorationStrategy {

    public static final String ID = "alternative_histories";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Iterator<Probe> probes(HypothesisContext ctx) {
        return ctx.metered(ID, LazyIterators.flatMap(ctx.continuations().iterator(), c ->
                LazyIterators.flatMap(LazyIterators.range(ctx.states()), s -> {
                    List<List<String>> hs = ctx.histories(s);
                    return hs.subList(Math.min(1, hs.size()), hs.size()).stream()
                            .map(h -> new Probe(Words.concat(h, c), new ProbeOrigin(ID, ctx.id(), h, List.of(), null, c)))
                            .iterator();
                })));
    }
}
