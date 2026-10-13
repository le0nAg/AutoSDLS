package autosdls.core.report;

import java.io.PrintStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * Differential analysis of two Mealy models ({@code autosdls diff}): where {@code compare} answers
 * with one separating word, this enumerates the behavioural divergences over the shared alphabet.
 * <p>
 * The product of the two models is explored breadth first from the initial pair, following a
 * transition only while both models answer alike; at every product state, each input on which
 * the outputs differ is a divergence. Divergences are therefore grouped by the common access
 * sequence that reaches them (the shortest input word both models answer identically), which is
 * the conformance-oracle view of Aarts, Kuppens, Tretmans, Vaandrager & Verwer (2014): one model
 * is the oracle for the other, and the first disagreement along each agreeing prefix is the
 * finding; what happens after a disagreement is not compared, because the two systems are no
 * longer in comparable states. The set is empty iff the models are equivalent on the shared
 * alphabet (every separating word has a longest agreeing prefix, whose last symbol is a divergence).
 *
 * @param reference   name of the reference model
 * @param candidate   name of the candidate model
 * @param shared      the inputs both models have (comparison alphabet)
 * @param onlyRef     inputs only the reference has
 * @param onlyCand    inputs only the candidate has
 * @param groups      the divergences, grouped by common access sequence
 * @param productStates product states explored (pairs reached by an agreeing prefix)
 */
public record ModelDiff(String reference, String candidate, List<String> shared, List<String> onlyRef,
                        List<String> onlyCand, List<Group> groups, int productStates) {

    /** One input the two models answer differently after the common prefix. */
    public record Difference(String input, String referenceOutput, String candidateOutput) {}

    /** The divergences reachable by one common access sequence. */
    public record Group(List<String> prefix, List<String> prefixOutputs, int referenceState, int candidateState,
                        List<Difference> differences) {
        public String prefixTrace() {
            if (prefix.isEmpty()) return "ε";
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < prefix.size(); i++) {
                if (i > 0) b.append(" · ");
                b.append(prefix.get(i)).append('/').append(prefixOutputs.get(i));
            }
            return b.toString();
        }
    }

    public boolean equivalent() { return groups.isEmpty(); }

    public int count() { return groups.stream().mapToInt(g -> g.differences().size()).sum(); }

    /** input -> number of product states on which it diverges. */
    public Map<String, Integer> byInput() {
        Map<String, Integer> m = new TreeMap<>();
        for (Group g : groups) for (Difference d : g.differences()) m.merge(d.input(), 1, Integer::sum);
        return m;
    }

    public static <SA, TA, SB, TB> ModelDiff of(String refName, MealyMachine<SA, String, TA, String> ref, Collection<String> refInputs,
                                                String candName, MealyMachine<SB, String, TB, String> cand, Collection<String> candInputs) {
        List<String> shared = new ArrayList<>();
        List<String> onlyRef = new ArrayList<>(), onlyCand = new ArrayList<>();
        Set<String> c = new HashSet<>(candInputs);
        for (String i : refInputs) (c.contains(i) ? shared : onlyRef).add(i);
        Set<String> r = new HashSet<>(refInputs);
        for (String i : candInputs) if (!r.contains(i)) onlyCand.add(i);

        List<SA> refStates = new ArrayList<>(ref.getStates());
        List<SB> candStates = new ArrayList<>(cand.getStates());
        record Pair<A, B>(A a, B b) {}
        Map<Pair<SA, SB>, Word<String>> access = new LinkedHashMap<>();
        Deque<Pair<SA, SB>> queue = new ArrayDeque<>();
        Pair<SA, SB> init = new Pair<>(ref.getInitialState(), cand.getInitialState());
        access.put(init, Word.epsilon());
        queue.add(init);
        List<Group> groups = new ArrayList<>();
        while (!queue.isEmpty()) {
            Pair<SA, SB> p = queue.poll();
            Word<String> w = access.get(p);
            List<Difference> diffs = new ArrayList<>();
            for (String i : shared) {
                TA ta = ref.getTransition(p.a(), i);
                TB tb = cand.getTransition(p.b(), i);
                String oa = ta == null ? null : ref.getTransitionOutput(ta);
                String ob = tb == null ? null : cand.getTransitionOutput(tb);
                if (oa == null || ob == null) {
                    if (oa != null || ob != null) diffs.add(new Difference(i, String.valueOf(oa), String.valueOf(ob)));
                    continue; // partial model: nothing to follow
                }
                if (!oa.equals(ob)) {
                    diffs.add(new Difference(i, oa, ob));
                    continue; // not comparable beyond a disagreement
                }
                Pair<SA, SB> next = new Pair<>(ref.getSuccessor(ta), cand.getSuccessor(tb));
                if (!access.containsKey(next)) {
                    access.put(next, w.append(i));
                    queue.add(next);
                }
            }
            if (!diffs.isEmpty()) {
                groups.add(new Group(w.asList(), ref.computeOutput(w).asList(), refStates.indexOf(p.a()), candStates.indexOf(p.b()),
                        List.copyOf(diffs)));
            }
        }
        return new ModelDiff(refName, candName, List.copyOf(shared), List.copyOf(onlyRef), List.copyOf(onlyCand),
                List.copyOf(groups), access.size());
    }

    public void print(PrintStream out) {
        out.println("diff: " + reference + " vs " + candidate + " over " + shared.size() + " shared input(s)"
                + (onlyRef.isEmpty() ? "" : "; only in " + reference + ": " + onlyRef)
                + (onlyCand.isEmpty() ? "" : "; only in " + candidate + ": " + onlyCand));
        if (equivalent()) {
            out.println("EQUIVALENT on the shared alphabet: no divergence over " + productStates + " product state(s)");
            return;
        }
        out.println("DIFFERENT: " + count() + " divergence(s) in " + groups.size() + " state(s) reached by a common prefix ("
                + productStates + " product states explored)");
        for (Group g : groups) {
            out.println("  after " + g.prefixTrace() + "   [" + reference + " s" + g.referenceState() + ", " + candidate + " s" + g.candidateState() + "]");
            for (Difference d : g.differences()) {
                out.println("    " + d.input() + ":  " + reference + " " + d.referenceOutput() + "  |  " + candidate + " " + d.candidateOutput());
            }
        }
        out.println("by input: " + byInput());
    }

    public Map<String, Object> toJson() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("reference", reference);
        m.put("candidate", candidate);
        m.put("shared_inputs", shared);
        m.put("only_in_reference", onlyRef);
        m.put("only_in_candidate", onlyCand);
        m.put("equivalent", equivalent());
        m.put("product_states", productStates);
        m.put("divergences", count());
        m.put("by_input", byInput());
        List<Map<String, Object>> gs = new ArrayList<>();
        for (Group g : groups) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put("prefix", g.prefix());
            e.put("prefix_outputs", g.prefixOutputs());
            e.put("reference_state", g.referenceState());
            e.put("candidate_state", g.candidateState());
            List<Map<String, String>> ds = new ArrayList<>();
            for (Difference d : g.differences()) {
                Map<String, String> x = new LinkedHashMap<>();
                x.put("input", d.input());
                x.put("reference", d.referenceOutput());
                x.put("candidate", d.candidateOutput());
                ds.add(x);
            }
            e.put("differences", ds);
            gs.add(e);
        }
        m.put("groups", gs);
        return m;
    }

    /** The symbols that ever diverge, in alphabet order. */
    public Set<String> divergingInputs() {
        Set<String> s = new LinkedHashSet<>();
        for (String i : shared) if (byInput().containsKey(i)) s.add(i);
        return s;
    }
}
