package autosdls.core.explore;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.SplittableRandom;

import autosdls.core.config.RunConfig;
import autosdls.core.property.PropertySpec;

/**
 * {@code access(q) · w^k · c}: short cycles {@code w} (length {@code 1..max_length}) that the
 * hypothesis says return to {@code q}, repeated at every checkpoint {@code k} — 1, 2, 4, … rather
 * than only the final count — then every continuation. Each probe starts from its own reset, and
 * every SUT output is compared: the hypothesis claims the SUT is back in {@code q}, nothing more.
 * Self-loops are the length-one cycles. A cycle through a sink output ({@code REFUSED},
 * {@code NO_RESPONSE}) is skipped: everything after it is the adapter's virtual answer.
 *
 * <p>Cycles are found by a walk over the hypothesis pruned by the distance back to {@code q}, one
 * state at a time and only as far as the per-state cap needs; nothing enumerates every word.
 */
public final class Cycles implements ExplorationStrategy {

    public static final String ID = "cycles";

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Iterator<Probe> probes(HypothesisContext ctx) {
        List<List<List<String>>> memo = new ArrayList<>();
        for (int s = 0; s < ctx.states(); s++) memo.add(null);
        List<Integer> checkpoints = checkpoints(ctx);
        ctx.note("checkpoints", checkpoints);
        return ctx.metered(ID, LazyIterators.flatMap(checkpoints.iterator(), k ->
                LazyIterators.flatMap(ctx.continuations().iterator(), c ->
                        LazyIterators.flatMap(LazyIterators.range(ctx.states()), s -> {
                            if (memo.get(s) == null) memo.set(s, cyclesOf(ctx, s));
                            return memo.get(s).stream().map(w -> new Probe(Words.concat(ctx.access(s), Words.repeat(w, k), c),
                                    new ProbeOrigin(ID, ctx.id(), ctx.access(s), w, k, c))).iterator();
                        }))));
    }

    /**
     * The configured checkpoints first (so a budget cut keeps their order), then their neighbours
     * {@code k±1} ({@code cycles.checkpoint_neighbors}), then {@code cycles.sampled_checkpoints}
     * counts drawn from {@code [1, last configured]}. An effect seen only at repetition 7 is missed
     * by 4 and 8 but not by 7; sampling still cannot reach every transient effect.
     */
    static List<Integer> checkpoints(HypothesisContext ctx) {
        RunConfig.Exploration x = ctx.settings();
        LinkedHashSet<Integer> out = new LinkedHashSet<>(x.repetitionCheckpoints);
        if (x.checkpointNeighbors) {
            for (int k : x.repetitionCheckpoints) {
                if (k > 1) out.add(k - 1);
                out.add(k + 1);
            }
        }
        int max = x.repetitionCheckpoints.getLast();
        SplittableRandom r = ctx.random("checkpoints");
        for (int added = 0, tries = 0; added < x.sampledCheckpoints && tries < 16 * (x.sampledCheckpoints + 1); tries++) {
            if (out.add(1 + r.nextInt(max))) added++;
        }
        return List.copyOf(out);
    }

    /**
     * Primitive cycles at {@code s}, at most {@code cycles.max_per_state}. Balanced (the default):
     * the slots go round-robin over lengths {@code 1..max_length}, and within one length round-robin
     * over first operations from a reproducibly rotated start, so self-loops cannot take every slot.
     * Unbalanced: shortlex order (the item-1 behaviour).
     */
    static List<List<String>> cyclesOf(HypothesisContext ctx, int s) {
        RunConfig.Exploration x = ctx.settings();
        int[] dist = ctx.distanceTo(s);
        int k = ctx.inputs().size();
        List<Iterator<List<String>>> byLength = new ArrayList<>();
        Iterator<List<String>> source;
        if (x.cyclesBalanced) {
            SplittableRandom r = ctx.random("cycles/" + s);
            for (int len = 1; len <= x.cycleMaxLength; len++) {
                int offset = k == 0 ? 0 : r.nextInt(k);
                List<Iterator<List<String>>> firsts = new ArrayList<>();
                for (int j = 0; j < k; j++) firsts.add(new Walk(ctx, s, len, (offset + j) % k, dist));
                byLength.add(LazyIterators.roundRobin(firsts));
            }
            source = LazyIterators.roundRobin(byLength);
        } else {
            source = LazyIterators.flatMap(LazyIterators.range(1, x.cycleMaxLength + 1), len -> new Walk(ctx, s, len, -1, dist));
        }
        List<List<String>> out = new ArrayList<>();
        while (out.size() < x.cycleMaxPerState && source.hasNext()) out.add(source.next());
        if (x.cyclesBalanced) {
            for (int len = 1; len <= byLength.size(); len++) {
                if (byLength.get(len - 1).hasNext()) ctx.truncateAtLeast("cycles.len" + len, 1);
            }
        } else if (source.hasNext()) {
            ctx.truncateAtLeast("cycles", 1);
        }
        return out;
    }

    /** {@code w} is not {@code v^n} for a shorter {@code v} (those are covered by the checkpoints). */
    static boolean primitive(List<String> w) {
        int n = w.size();
        for (int p = 1; p < n; p++) {
            if (n % p != 0) continue;
            boolean periodic = true;
            for (int k = p; k < n && periodic; k++) periodic = w.get(k).equals(w.get(k - p));
            if (periodic) return false;
        }
        return true;
    }

    /**
     * Primitive cycles of exactly {@code len} symbols at {@code s} in shortlex order, optionally
     * with a fixed first symbol: a depth-first walk that abandons a branch through a sink output or
     * one that cannot get back to {@code s} in the symbols left. Each expansion costs one
     * generation step; the walk stops when the generation budget does.
     */
    private static final class Walk implements Iterator<List<String>> {
        private final HypothesisContext ctx;
        private final int s;
        private final int len;
        private final int first;
        private final int[] dist;
        private final int[] sym;
        private final int[] state;
        private int depth;
        private List<String> next;
        private boolean done;

        Walk(HypothesisContext ctx, int s, int len, int first, int[] dist) {
            this.ctx = ctx;
            this.s = s;
            this.len = len;
            this.first = first;
            this.dist = dist;
            this.sym = new int[len];
            this.state = new int[len + 1];
            state[0] = s;
            sym[0] = first < 0 ? -1 : first - 1;
        }

        @Override
        public boolean hasNext() {
            if (next == null && !done) advance();
            return next != null;
        }

        @Override
        public List<String> next() {
            if (!hasNext()) throw new NoSuchElementException();
            List<String> w = next;
            next = null;
            return w;
        }

        private void advance() {
            var h = ctx.hypothesis();
            List<String> inputs = ctx.inputs();
            while (depth >= 0) {
                int limit = depth == 0 && first >= 0 ? first + 1 : inputs.size();
                if (++sym[depth] >= limit) {
                    depth--;
                    continue;
                }
                if (!ctx.spend(ID, 1)) break;
                String i = inputs.get(sym[depth]);
                Integer to = h.getSuccessor(state[depth], i);
                if (to == null || PropertySpec.isLostOutput(h.getOutput(state[depth], i))) continue;
                if (dist[to] > len - depth - 1) continue;
                state[depth + 1] = to;
                if (depth + 1 < len) {
                    sym[++depth] = -1;
                    continue;
                }
                if (to != s) continue;
                List<String> w = new ArrayList<>(len);
                for (int j = 0; j < len; j++) w.add(inputs.get(sym[j]));
                if (primitive(w)) {
                    next = List.copyOf(w);
                    return;
                }
            }
            done = true;
        }
    }
}
