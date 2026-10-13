package autosdls.core.property;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.fsa.impl.CompactDFA;

/**
 * A property monitor compiled for one run: the spec-form DFA of a {@link PropertySpec} resolved
 * against a concrete input/output alphabet, an initial state (the adapter's declaration wins
 * over the file's default) and the set of monitors currently known to be violated (for
 * {@code unless_violated}).
 * <p>
 * {@link #step} is the normative single-step semantics ({@code catalogue/properties/README.md},
 * "Semantics"; a line-by-line port of {@code step()} in {@code scripts/check-properties.py}):
 * a {@code NO_RESPONSE}/{@code REFUSED} output goes to {@code LOST}; an input the DFA does not
 * list stutters; the first matching transition wins, going to {@code DESYNC} instead of its
 * target when its {@code unless_violated} monitor is violated; no match stutters. {@code BAD},
 * {@code DESYNC} and {@code LOST} are absorbing; only {@code BAD} rejects.
 * <p>
 * {@link #dfa()} is the same monitor as a prefix-closed {@link CompactDFA} over {@code I ∪ O}:
 * every input letter leads to an intermediate state {@code q|i}, every output letter from there
 * to {@code step(q, i, o)}. It is what black-box checking needs as an artefact (Pellen et al.);
 * the product search and the runtime monitor both use {@link #step} directly, so the two views
 * cannot disagree.
 */
public final class MonitorDfa {

    /** Result of one step: the successor and the spec transition that fired ({@code null} on stutter/LOST). */
    public record Step(String to, PropertySpec.Transition fired) {}

    private final PropertySpec spec;
    private final String initial;
    private final Set<String> violated;
    private final Set<String> knownInputs;
    private final List<String> inputs;
    private final List<String> outputs;
    private CompactDFA<String> compiled;
    private Map<Integer, String> compiledNames;

    private MonitorDfa(PropertySpec spec, String initial, Set<String> violated,
                       Collection<String> inputs, Collection<String> outputs) {
        this.spec = spec;
        this.initial = initial;
        this.violated = Set.copyOf(violated);
        this.knownInputs = Set.copyOf(spec.inputs());
        this.inputs = List.copyOf(new TreeSet<>(inputs));
        this.outputs = List.copyOf(new TreeSet<>(outputs));
    }

    /**
     * @param initialOverride the adapter-declared start state for this monitor's machine, or {@code null}.
     *                        A stateless variant of a lifecycle property (e.g. {@code EP-1.r}, {@code q0/BAD})
     *                        ignores it and keeps its own initial state; a tracker must have the state or
     *                        compilation fails (a wrong adapter declaration is a loud error). Same rule as
     *                        {@code scripts/check-properties.py}.
     * @param violated        monitor names known to be violated on this run (pass-1 verdicts)
     * @param inputs          the run's input alphabet (letters of the compiled DFA)
     * @param outputs         the run's output alphabet, including {@code NO_RESPONSE}/{@code REFUSED}
     */
    public static MonitorDfa compile(PropertySpec spec, String initialOverride, Set<String> violated,
                                     Collection<String> inputs, Collection<String> outputs) {
        String init = initialOverride != null && !isStateless(spec) ? initialOverride : spec.initial();
        if (!spec.states().contains(init)) {
            throw new IllegalArgumentException(spec.monitorName() + ": initial state '" + init
                    + "' is not one of " + spec.states());
        }
        return new MonitorDfa(spec, init, violated, inputs, outputs);
    }

    /** A monitor with no lifecycle states of its own: {@code q0} is its only non-absorbing state. */
    static boolean isStateless(PropertySpec spec) {
        return spec.states().stream().filter(q -> !q.equals("BAD") && !q.equals("DESYNC") && !q.equals("LOST"))
                .allMatch(q -> q.equals("q0"));
    }

    public PropertySpec spec() { return spec; }
    public String initial() { return initial; }
    public Set<String> violated() { return violated; }

    public static boolean isAbsorbing(String state) {
        return PropertySpec.BAD.equals(state) || PropertySpec.DESYNC.equals(state) || PropertySpec.LOST.equals(state);
    }

    public static boolean isBad(String state) {
        return PropertySpec.BAD.equals(state);
    }

    /** The normative single-step semantics on an {@code (input, output)} pair. */
    public Step step(String q, String input, String output) {
        if (isAbsorbing(q)) {
            return new Step(q, null);
        }
        if (PropertySpec.isLostOutput(output)) {
            return new Step(PropertySpec.LOST, null);
        }
        if (!knownInputs.contains(input)) {
            return new Step(q, null);
        }
        for (PropertySpec.Transition t : spec.transitions()) {
            if (t.from().equals(q) && t.in().equals(input) && t.out().matches(output)) {
                if (t.unlessViolated() != null && violated.contains(t.unlessViolated())) {
                    return new Step(PropertySpec.DESYNC, t);
                }
                return new Step(t.to(), t);
            }
        }
        return new Step(q, null);
    }

    /** Runs a whole trace from the initial state; the state after the last pair. */
    public String run(List<String> ins, List<String> outs) {
        String q = initial;
        for (int i = 0; i < ins.size(); i++) {
            q = step(q, ins.get(i), outs.get(i)).to();
        }
        return q;
    }

    /** The monitor as a deterministic, complete, prefix-closed DFA over {@code I ∪ O}. */
    public synchronized CompactDFA<String> dfa() {
        if (compiled == null) {
            compileDfa();
        }
        return compiled;
    }

    /** State names of {@link #dfa()}: spec states, {@code LOST}, and intermediates {@code q|i}. */
    public synchronized Map<Integer, String> dfaStateNames() {
        dfa();
        return compiledNames;
    }

    /** {@code I ∪ O}, inputs first, as used by {@link #dfa()}. */
    public Alphabet<String> ioAlphabet() {
        List<String> letters = new ArrayList<>(inputs);
        for (String o : outputs) {
            if (letters.contains(o)) {
                throw new IllegalStateException("symbol '" + o + "' is both an input and an output");
            }
            letters.add(o);
        }
        return Alphabets.fromList(letters);
    }

    private void compileDfa() {
        Alphabet<String> io = ioAlphabet();
        CompactDFA<String> d = new CompactDFA<>(io);
        Map<String, Integer> index = new LinkedHashMap<>();
        Map<Integer, String> names = new LinkedHashMap<>();
        List<String> states = new ArrayList<>(spec.states());
        for (String s : List.of(PropertySpec.BAD, PropertySpec.DESYNC, PropertySpec.LOST)) {
            if (!states.contains(s)) {
                states.add(s);
            }
        }
        for (String s : states) {
            int id = s.equals(initial) ? d.addInitialState(!isBad(s)) : d.addState(!isBad(s));
            index.put(s, id);
            names.put(id, s);
        }
        for (String s : states) {
            int from = index.get(s);
            if (isAbsorbing(s)) {
                for (String letter : io) {
                    d.addTransition(from, letter, from);
                }
                continue;
            }
            for (String o : outputs) {
                d.addTransition(from, o, from); // an output before any input: ill-formed, stutter
            }
            for (String i : inputs) {
                int mid = d.addState(true);
                names.put(mid, s + "|" + i);
                d.addTransition(from, i, mid);
                for (String i2 : inputs) {
                    d.addTransition(mid, i2, mid); // two inputs in a row: ill-formed, stutter
                }
                for (String o : outputs) {
                    d.addTransition(mid, o, index.get(step(s, i, o).to()));
                }
            }
        }
        compiled = d;
        compiledNames = Map.copyOf(names);
    }
}
