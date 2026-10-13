package autosdls.core.explore;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The run's executed histories as a bounded prefix tree: every exploration execution (probes and
 * confirmations, across hypotheses) adds its physically executed steps with the outputs observed.
 * Two histories the hypothesis merges stay two nodes here, so they remain separate starting points
 * for {@link TraceFrontier}. The tree only selects tests: a recorded output is never an answer
 * for the learner, and every extension is executed afresh from reset.
 */
public final class TraceTree {

    /** One executed history: the path from the root. Nodes are numbered in insertion order. */
    public static final class Node {
        final int id;
        final Node parent;
        final String input;
        final String output;
        final int depth;
        final Map<String, Node> children = new LinkedHashMap<>();

        Node(int id, Node parent, String input, String output) {
            this.id = id;
            this.parent = parent;
            this.input = input;
            this.output = output;
            this.depth = parent == null ? 0 : parent.depth + 1;
        }

        /** The input word from the root to this node. */
        public List<String> history() {
            String[] w = new String[depth];
            for (Node n = this; n.parent != null; n = n.parent) w[n.depth - 1] = n.input;
            return List.of(w);
        }

        public boolean explored(String input) {
            return children.containsKey(input);
        }

        public int childCount() {
            return children.size();
        }
    }

    private final int maxNodes;
    private final List<Node> nodes = new ArrayList<>();
    private long dropped;
    private long conflicts;

    public TraceTree(int maxNodes) {
        this.maxNodes = maxNodes;
        nodes.add(new Node(0, null, null, null));
    }

    /**
     * Adds the physically executed prefix of {@code o}: steps after the first sink output are the
     * adapter's virtual answers and are left out. A step that would exceed {@code max_nodes} is
     * dropped (counted). An output differing from one recorded earlier keeps the first and is
     * counted as a conflict; confirmation, not this tree, decides what is reproducible.
     */
    public void add(ProbeObservation o) {
        int limit = o.sinkFrom() < 0 ? o.observed().size() : Math.min(o.observed().size(), o.sinkFrom() + 1);
        Node cur = nodes.getFirst();
        for (int j = 0; j < limit; j++) {
            String in = o.executed().get(j);
            String out = o.observed().get(j);
            Node child = cur.children.get(in);
            if (child == null) {
                if (nodes.size() >= maxNodes) {
                    dropped += limit - j;
                    return;
                }
                child = new Node(nodes.size(), cur, in, out);
                cur.children.put(in, child);
                nodes.add(child);
            } else if (!child.output.equals(out)) {
                conflicts++;
            }
            cur = child;
        }
    }

    public Node root() {
        return nodes.getFirst();
    }

    /** The nodes so far, parents before children. */
    public List<Node> nodes() {
        return List.copyOf(nodes);
    }

    public int size() {
        return nodes.size();
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("nodes", nodes.size());
        m.put("max_nodes", maxNodes);
        m.put("dropped_steps", dropped);
        m.put("output_conflicts", conflicts);
        return m;
    }
}
