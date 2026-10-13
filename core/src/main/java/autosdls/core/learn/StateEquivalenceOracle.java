package autosdls.core.learn;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

import autosdls.adapter.ReadoutSUL;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.query.DefaultQuery;
import de.learnlib.sul.SUL;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.util.automaton.Automata;
import net.automatalib.word.Word;
import net.automatalib.word.WordBuilder;

/**
 * The conformance oracle of sound black-box checking ({@code equivalence.sound_bbc}): Meijer &
 * van de Pol's state-equivalence check (Sound black-box checking in the LearnLib, 2019, Def. 8)
 * applied to the whole hypothesis instead of a state bound.
 * <p>
 * {@code State(σ)} is the adapter readout after input {@code σ}, restricted to the fields the
 * adapter declares as its state ({@code state_readout:}). The implementation is explored at
 * readout granularity: from the reset readout, every input is applied after the access word of
 * every readout seen so far, breadth first, until no new readout appears. The hypothesis
 * {@code H} is <em>closed</em> when every such step answers as {@code H} does and every readout
 * belongs to exactly one hypothesis state (the state {@code H} reaches on the readout's access
 * word). If the readout is a state function of the implementation (equal readouts ⇒ equal
 * future behaviour — the assumption {@link ReadoutSUL} states) a closed hypothesis is the
 * quotient of the implementation's reachable part: no counterexample exists and no state bound is
 * involved. If the readout is not a state function this is not a proof, which is why a closure is
 * reported as such and the assumption is named in the report. A readout finer than the behaviour
 * (several readouts per hypothesis state) only costs queries; one with a counter in it never
 * terminates, so the exploration stops at {@code maxReadouts} and reports UNRESOLVED.
 * <p>
 * When a readout is reached under two different hypothesis states, the hypothesis' own
 * separating word between them is appended to the second access word: a disagreement is a
 * genuine counterexample handed to the learner (found at depth the bounded tester might not
 * reach); none means the readout and the behaviour disagree — COLLISION, not closed — and the run
 * falls back to the bounded tester for this hypothesis.
 */
public final class StateEquivalenceOracle implements MealyEquivalenceOracle<String, String> {

    public enum Status { CLOSED, UNOBSERVABLE, COLLISION, UNRESOLVED, COUNTEREXAMPLE }

    /** Outcome on one hypothesis: {@code fields} are the readout keys the closure is relative to. */
    public record Closure(Status status, int states, int readouts, long queries, String detail, List<String> fields) {
        public boolean closed() { return status == Status.CLOSED; }
        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("status", status.name());
            m.put("hypothesis_states", states);
            m.put("readouts", readouts);
            m.put("queries", queries);
            m.put("readout_fields", fields);
            m.put("detail", detail);
            return m;
        }
    }

    private final SUL<String, String> sul;      // stepped (counted) view
    private final ReadoutSUL readouts;          // the same process, observed
    private final Set<String> stateFields;      // empty = every OBSERVE field
    private final int maxReadouts;
    private Closure last;
    private Object lastHypothesis;
    private long queries;
    private final List<Closure> history = new ArrayList<>();

    public StateEquivalenceOracle(SUL<String, String> sul, ReadoutSUL readouts) {
        this(sul, readouts, Set.of(), 4096);
    }

    public StateEquivalenceOracle(SUL<String, String> sul, ReadoutSUL readouts, Collection<String> stateFields, int maxReadouts) {
        this.sul = sul;
        this.readouts = readouts;
        this.stateFields = Set.copyOf(stateFields);
        this.maxReadouts = maxReadouts;
    }

    /** The closure verdict on the hypothesis last examined. */
    public Closure last() { return last; }

    public boolean closed(Object hypothesis) {
        return last != null && lastHypothesis == hypothesis && last.closed();
    }

    /** Every hypothesis' outcome, in order. */
    public List<Closure> history() { return List.copyOf(history); }

    private record Run(Word<String> outputs, Map<String, String> readout) {}

    private Run run(Word<String> word) {
        queries++;
        WordBuilder<String> outs = new WordBuilder<>(word.length());
        sul.pre();
        try {
            for (String i : word) {
                outs.add(sul.step(i));
            }
            Map<String, String> r = readouts.readout();
            if (!stateFields.isEmpty()) {
                if (!r.keySet().containsAll(stateFields)) return new Run(outs.toWord(), Map.of());
                Map<String, String> f = new LinkedHashMap<>();
                r.forEach((k, v) -> { if (stateFields.contains(k)) f.put(k, v); });
                r = f;
            }
            return new Run(outs.toWord(), Map.copyOf(r));
        } finally {
            sul.post();
        }
    }

    @Override
    public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> hypothesis,
                                                                 Collection<? extends String> inputs) {
        return find(hypothesis, inputs);
    }

    private record Node<S>(S state, Word<String> access) {}

    private <S, T> DefaultQuery<String, Word<String>> find(MealyMachine<S, String, T, String> h, Collection<? extends String> inputs) {
        List<String> ins = List.copyOf(inputs);
        long q0 = queries;
        lastHypothesis = h;
        int states = h.size();

        Map<Map<String, String>, Node<S>> seen = new LinkedHashMap<>();
        Deque<Node<S>> queue = new ArrayDeque<>();
        Run r0 = run(Word.epsilon());
        if (r0.readout().isEmpty()) {
            return done(h, Status.UNOBSERVABLE, states, 0, q0, "OBSERVE unsupported, or none of the state fields " + stateFields + " present", List.of(), null);
        }
        List<String> fields = List.copyOf(r0.readout().keySet());
        Node<S> root = new Node<>(h.getInitialState(), Word.epsilon());
        seen.put(r0.readout(), root);
        queue.add(root);

        while (!queue.isEmpty()) {
            Node<S> n = queue.poll();
            for (String i : ins) {
                Word<String> w = n.access().append(i);
                Run r = run(w);
                DefaultQuery<String, Word<String>> ce = disagreement(h, w, r.outputs());
                if (ce != null) {
                    return done(h, Status.COUNTEREXAMPLE, states, seen.size(), q0, "the implementation answered " + w + " differently", fields, ce);
                }
                if (r.readout().isEmpty()) {
                    return done(h, Status.UNOBSERVABLE, states, seen.size(), q0,
                            "state readout unavailable after " + w, fields, null);
                }
                S target = h.getSuccessor(n.state(), i);
                Node<S> known = seen.get(r.readout());
                if (known == null) {
                    if (seen.size() >= maxReadouts) {
                        return done(h, Status.UNRESOLVED, states, seen.size(), q0, "more than " + maxReadouts
                                + " distinct readouts: a state field carries a counter or is otherwise not finite", fields, null);
                    }
                    Node<S> node = new Node<>(target, w);
                    seen.put(r.readout(), node);
                    queue.add(node);
                } else if (!Objects.equals(known.state(), target)) {
                    // One readout, two hypothesis states: the hypothesis' separating word decides.
                    Word<String> sep = Automata.findSeparatingWord(h, target, known.state(), ins);
                    if (sep != null) {
                        Word<String> probe = w.concat(sep);
                        DefaultQuery<String, Word<String>> pce = disagreement(h, probe, run(probe).outputs());
                        if (pce != null) {
                            return done(h, Status.COUNTEREXAMPLE, states, seen.size(), q0, "after " + w + " the readout " + r.readout()
                                    + " is that of " + known.access() + ", a different hypothesis state; separating word " + sep + " exposed it", fields, pce);
                        }
                    }
                    return done(h, Status.COLLISION, states, seen.size(), q0, "readout " + r.readout() + " is reached under two hypothesis states ("
                            + known.access() + " and " + w + ") that the implementation does not tell apart: the readout is not a state function", fields, null);
                }
            }
        }
        return done(h, Status.CLOSED, states, seen.size(), q0, seen.size() + " readouts explored, every step answered as the hypothesis does and every readout belongs to one state", fields, null);
    }

    private DefaultQuery<String, Word<String>> done(Object h, Status st, int states, int readouts, long q0, String detail,
                                                    List<String> fields, DefaultQuery<String, Word<String>> ce) {
        last = new Closure(st, states, readouts, queries - q0, detail, fields);
        lastHypothesis = h;
        history.add(last);
        return ce;
    }

    private static DefaultQuery<String, Word<String>> disagreement(MealyMachine<?, String, ?, String> h, Word<String> w, Word<String> sut) {
        Word<String> expected = h.computeOutput(w);
        if (expected.equals(sut)) {
            return null;
        }
        // the shortest prefix on which they differ is the counterexample
        int k = 0;
        while (k < w.length() && expected.getSymbol(k).equals(sut.getSymbol(k))) k++;
        Word<String> prefix = w.prefix(k + 1);
        DefaultQuery<String, Word<String>> q = new DefaultQuery<>(prefix);
        q.answer(sut.prefix(k + 1));
        return q;
    }
}
