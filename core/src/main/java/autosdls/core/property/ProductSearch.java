package autosdls.core.property;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

/**
 * Emptiness check of {@code model × monitor}: breadth-first search over the synchronous product
 * of a Mealy machine (hypothesis or final model) and a {@link MonitorDfa}, returning the shortest
 * input word into {@code BAD} for every distinct violating spec edge. A port of {@code check()}
 * in {@code scripts/check-properties.py}: inputs are expanded in sorted order, absorbing product
 * states are not expanded, so witnesses agree with the reference checker modulo ordering.
 */
public final class ProductSearch {

    /** A shortest path into {@code BAD} through spec edge {@code edge}. */
    public record Witness(Word<String> inputs, Word<String> outputs, PropertySpec.Transition edge) {

        public String trace() {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < inputs.length(); i++) {
                if (i > 0) {
                    sb.append(" · ");
                }
                sb.append(inputs.getSymbol(i)).append('/').append(outputs.getSymbol(i));
            }
            return sb.toString();
        }
    }

    private ProductSearch() {}

    public static <S, T> List<Witness> search(MealyMachine<S, String, T, String> model,
                                              Collection<String> inputs, MonitorDfa dfa) {
        List<String> sorted = new ArrayList<>(new TreeSet<>(inputs));
        record Node<S>(S s, String q, List<String> ins, List<String> outs) {}
        record Key<S>(S s, String q) {}

        S s0 = model.getInitialState();
        if (s0 == null) {
            return List.of();
        }
        Deque<Node<S>> queue = new ArrayDeque<>();
        Set<Key<S>> seen = new HashSet<>();
        Map<PropertySpec.Transition, Witness> found = new LinkedHashMap<>();
        queue.add(new Node<>(s0, dfa.initial(), List.of(), List.of()));
        seen.add(new Key<>(s0, dfa.initial()));
        while (!queue.isEmpty()) {
            Node<S> n = queue.poll();
            if (MonitorDfa.isAbsorbing(n.q())) {
                continue;
            }
            for (String i : sorted) {
                T t = model.getTransition(n.s(), i);
                if (t == null) {
                    continue; // partial model: nothing to conclude on this branch
                }
                String o = model.getTransitionOutput(t);
                S s2 = model.getSuccessor(t);
                MonitorDfa.Step step = dfa.step(n.q(), i, o);
                List<String> ins = append(n.ins(), i);
                List<String> outs = append(n.outs(), o);
                if (MonitorDfa.isBad(step.to())) {
                    found.putIfAbsent(step.fired(), new Witness(Word.fromList(ins), Word.fromList(outs), step.fired()));
                    continue;
                }
                Key<S> k = new Key<>(s2, step.to());
                if (seen.add(k)) {
                    queue.add(new Node<>(s2, step.to(), ins, outs));
                }
            }
        }
        return List.copyOf(found.values());
    }

    private static List<String> append(List<String> l, String x) {
        List<String> out = new ArrayList<>(l.size() + 1);
        out.addAll(l);
        out.add(x);
        return out;
    }
}
