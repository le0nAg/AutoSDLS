package autosdls.core.explore;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.Set;
import java.util.SplittableRandom;

/**
 * {@code h · e}: extend the frontier of this run's executed histories ({@link TraceTree}) rather
 * than only shortest accesses. Histories the hypothesis merges into one state stay separate
 * starting points, so an underexplored one can reveal a distinction its shortest access hides
 * (AALpy's cache-tree exploration). Nodes are taken in batches — a snapshot of the tree, so
 * extensions run this round join the next batch — ranked: histories that are not the shortest
 * access of a state other histories also reach first, then fewest explored children, then
 * shortest, then a reproducible random tiebreak. Each node gets every unexplored single input,
 * then random words of length {@code 2..trace_frontier.max_extension}; at most
 * {@code trace_frontier.max_probes} probes per hypothesis. Every probe replays the full history
 * from reset; recorded outputs only choose the test.
 */
public final class TraceFrontier implements ExplorationStrategy {

    public static final String ID = "trace_frontier";

    /** Random extensions per node, after its unexplored single inputs. */
    static final int RANDOM_PER_NODE = 2;

    @Override
    public String id() {
        return ID;
    }

    @Override
    public Iterator<Probe> probes(HypothesisContext ctx) {
        TraceTree tree = ctx.traces();
        if (tree == null) return Collections.emptyIterator();
        SplittableRandom r = ctx.random(ID);
        int maxProbes = ctx.settings().frontierMaxProbes;
        return ctx.metered(ID, new Iterator<>() {
            private final Set<Integer> extended = new HashSet<>();
            private final Deque<TraceTree.Node> batch = new ArrayDeque<>();
            private final Deque<Probe> pending = new ArrayDeque<>();
            private int emitted;

            @Override
            public boolean hasNext() {
                while (pending.isEmpty() && emitted < maxProbes) {
                    if (batch.isEmpty() && !snapshot()) return false;
                    TraceTree.Node n = batch.poll();
                    extended.add(n.id);
                    extend(n);
                }
                return !pending.isEmpty() && emitted < maxProbes;
            }

            @Override
            public Probe next() {
                if (!hasNext()) throw new NoSuchElementException();
                emitted++;
                return pending.poll();
            }

            private boolean snapshot() {
                List<TraceTree.Node> nodes = tree.nodes();
                ctx.spend(ID, nodes.size());
                Integer[] state = new Integer[nodes.size()];
                int[] reached = new int[ctx.states()];
                long[] tiebreak = new long[nodes.size()];
                for (TraceTree.Node n : nodes) {
                    state[n.id] = n.parent == null ? ctx.hypothesis().getInitialState()
                            : state[n.parent.id] == null ? null : ctx.hypothesis().getSuccessor(state[n.parent.id], n.input);
                    if (state[n.id] != null) reached[state[n.id]]++;
                    tiebreak[n.id] = r.nextLong();
                }
                List<TraceTree.Node> open = new ArrayList<>();
                boolean[] merged = new boolean[nodes.size()];
                for (TraceTree.Node n : nodes) {
                    if (extended.contains(n.id) || state[n.id] == null) continue;
                    open.add(n);
                    merged[n.id] = reached[state[n.id]] > 1 && !n.history().equals(ctx.access(state[n.id]));
                }
                open.sort(Comparator.<TraceTree.Node>comparingInt(n -> merged[n.id] ? 0 : 1)
                        .thenComparingInt(TraceTree.Node::childCount)
                        .thenComparingInt(n -> n.depth)
                        .thenComparingLong(n -> tiebreak[n.id]));
                batch.addAll(open);
                return !batch.isEmpty();
            }

            private void extend(TraceTree.Node n) {
                List<String> h = n.history();
                for (String i : ctx.inputs()) {
                    if (!n.explored(i)) pending.add(probe(h, List.of(i)));
                }
                int max = ctx.settings().frontierMaxExtension;
                if (max < 2 || ctx.inputs().isEmpty()) return;
                for (int j = 0; j < RANDOM_PER_NODE; j++) {
                    int len = 2 + r.nextInt(max - 1);
                    List<String> e = new ArrayList<>(len);
                    for (int x = 0; x < len; x++) e.add(ctx.inputs().get(r.nextInt(ctx.inputs().size())));
                    pending.add(probe(h, e));
                }
            }

            private Probe probe(List<String> h, List<String> e) {
                return new Probe(Words.concat(h, e), new ProbeOrigin(ID, ctx.id(), h, e, null, List.of()));
            }
        });
    }
}
