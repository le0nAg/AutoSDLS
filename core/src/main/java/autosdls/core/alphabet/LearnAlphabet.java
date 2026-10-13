package autosdls.core.alphabet;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.adapter.AdapterDescriptor;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.alphabet.impl.Alphabets;

/**
 * The abstraction a model is relative to (invariant 6): input symbols, output vocabulary,
 * specified state names, named batches, and when loaded from {@code alphabet.json}
 */
public final class LearnAlphabet {

    private final List<String> inputs;
    private final Set<String> outputs;
    private final List<String> states;
    private final Map<String, List<String>> batches;
    private final Map<String, Map<String, Object>> provenance;

    public LearnAlphabet(List<String> inputs, Collection<String> outputs, List<String> states,
                         Map<String, List<String>> batches, Map<String, Map<String, Object>> provenance) {
        this.inputs = List.copyOf(inputs);
        Set<String> outs = new LinkedHashSet<>(outputs);
        outs.add(AdapterDescriptor.OUT_NO_RESPONSE); // emitted by the core, never by an adapter
        outs.add(AdapterDescriptor.OUT_REFUSED);
        this.outputs = Set.copyOf(outs);
        this.states = List.copyOf(states);
        this.batches = Map.copyOf(batches);
        this.provenance = Map.copyOf(provenance);
    }

    /** Inputs restricted to the union of the named batches; the full input list if none given. */
    public LearnAlphabet select(Collection<String> batchNames) {
        if (batchNames == null || batchNames.isEmpty()) {
            return this;
        }
        Set<String> chosen = new LinkedHashSet<>();
        for (String b : batchNames) {
            List<String> syms = batches.get(b);
            if (syms == null) {
                throw new IllegalArgumentException("unknown batch '" + b + "'; known: " + batches.keySet());
            }
            chosen.addAll(syms);
        }
        return new LearnAlphabet(new ArrayList<>(chosen), outputs, states, batches, provenance);
    }

    /** Inputs restricted to what the adapter declared in {@code CAPS} (wire form). */
    public LearnAlphabet restrictToCapabilities(Set<String> wireCaps) {
        List<String> kept = inputs.stream().filter(s -> wireCaps.contains(autosdls.adapter.Symbols.toWire(s))).toList();
        return new LearnAlphabet(kept, outputs, states, batches, provenance);
    }

    public Alphabet<String> toAutomataLib() {
        return Alphabets.fromList(inputs);
    }

    public List<String> inputs() { return inputs; }
    public Set<String> outputs() { return outputs; }
    public List<String> states() { return states; }
    public Map<String, List<String>> batches() { return batches; }
    /** {@code symbol -> provenance fields} from alphabet.json; empty for a YAML alphabet. */
    public Map<String, Map<String, Object>> provenance() { return provenance; }

    /** Provenance of the selected inputs only, for the report. */
    public Map<String, Map<String, Object>> selectedProvenance() {
        Map<String, Map<String, Object>> m = new LinkedHashMap<>();
        for (String i : inputs) {
            Map<String, Object> p = provenance.get(i);
            if (p != null) {
                m.put(i, p);
            }
        }
        return m;
    }
}
