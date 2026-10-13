package autosdls.core.explore;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.SplittableRandom;

/**
 * {@code access(q) · a · b · c}: exercise adjacent transitions {@code a} then {@code b} from
 * state {@code q} as a pair, so an interaction is tested even when both transitions were already
 * tested separately (AALpy's k-way transition coverage, k = 2). Pairs already followed with
 * matching outputs on this hypothesis — by any strategy — are skipped when reached; an
 * {@code unguided_share} of the probes picks a random pair regardless of coverage, so selection
 * does not depend on the coverage signal alone. Each pair takes the first
 * {@code transition_pairs.continuations} shared continuations (the empty word first).
 * Coverage is of the hypothesis, recomputed with each new context: a scheduling signal, not
 * implementation-state coverage.
 */
public final class TransitionPairs implements ExplorationStrategy {

    public static final String ID = "transition_pairs";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Iterator<Probe> probes(HypothesisContext ctx) {
        int n = ctx.states();
        int k = ctx.inputs().size();
        long total = (long) n * k * k;
        List<List<String>> conts = ctx.continuations().subList(0, Math.min(ctx.settings().pairContinuations,
                ctx.continuations().size()));
        double share = ctx.settings().pairUnguidedShare;
        SplittableRandom r = ctx.random(ID);
        return ctx.metered(ID, new Iterator<>() {
            private final Deque<Probe> pending = new ArrayDeque<>();
            private long cursor;
            private long unguidedLeft = total;

            @Override
            public boolean hasNext() {
                while (pending.isEmpty()) {
                    if (share > 0 && unguidedLeft > 0 && r.nextDouble() < share) {
                        unguidedLeft--;
                        enqueue(r.nextLong(total));
                        continue;
                    }
                    while (cursor < total && covered(cursor)) {
                        cursor++;
                        if (!ctx.spend(ID, 1)) return false;
                    }
                    if (cursor >= total) return false;
                    enqueue(cursor++);
                }
                return true;
            }

            @Override
            public Probe next() {
                if (!hasNext()) throw new NoSuchElementException();
                return pending.poll();
            }

            private boolean covered(long p) {
                return ctx.pairCovered((int) (p / ((long) k * k)), (int) (p / k % k), (int) (p % k));
            }

            private void enqueue(long p) {
                int q = (int) (p / ((long) k * k));
                List<String> ab = List.of(ctx.inputs().get((int) (p / k % k)), ctx.inputs().get((int) (p % k)));
                for (List<String> c : conts) {
                    pending.add(new Probe(Words.concat(ctx.access(q), ab, c), new ProbeOrigin(ID, ctx.id(), ctx.access(q), ab, null, c)));
                }
            }
        });
    }
}
