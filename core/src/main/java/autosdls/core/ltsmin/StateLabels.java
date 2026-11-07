package autosdls.core.ltsmin;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.LineProtocolAdapter;
import autosdls.adapter.StepResult;
import autosdls.adapter.Symbols;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import net.automatalib.automaton.transducer.MealyMachine;

/**
 * The labelling oracle of {@code notes/tracker-dfas.md §4}, made concrete: every learned state
 * is named on each tracked machine by replaying its shortest access sequence on the SUT and
 * reading {@code OBSERVE} through the adapter's {@code readout:} block. Never used while
 * learning; only by {@code autosdls ltsmin}.
 *
 * @param labels    state index -> (machine -> state name)
 * @param machines  the machines every state is labelled on
 */
public record StateLabels(Map<Integer, Map<String, String>> labels, List<String> machines) {

    public Map<String, String> of(int state) {
        return labels.getOrDefault(state, Map.of());
    }

    /** Shortest access sequence of every state (BFS over the model). */
    public static <S, T> Map<S, List<String>> accessSequences(MealyMachine<S, String, T, String> m, Collection<String> inputs) {
        Map<S, List<String>> acc = new LinkedHashMap<>();
        S init = m.getInitialState();
        acc.put(init, List.of());
        Deque<S> queue = new ArrayDeque<>(List.of(init));
        while (!queue.isEmpty()) {
            S s = queue.poll();
            for (String i : inputs) {
                S t = m.getSuccessor(s, i);
                if (t != null && !acc.containsKey(t)) {
                    List<String> seq = new ArrayList<>(acc.get(s));
                    seq.add(i);
                    acc.put(t, List.copyOf(seq));
                    queue.add(t);
                }
            }
        }
        return acc;
    }

    /**
     * Label every state of {@code model} by replay on the adapter. Outputs observed during the
     * replay are compared with the model's; a mismatch is reported on {@code log} (the model is
     * then not the SUT's current behaviour) but labelling continues.
     */
    public static <S, T> StateLabels byReplay(MealyMachine<S, String, T, String> model, Collection<String> inputs,
                                              AdapterDescriptor descriptor, PrintStream log) {
        if (descriptor.readouts().isEmpty()) {
            throw new IllegalArgumentException("adapter '" + descriptor.name() + "' declares no readout: block (adapter.yaml)");
        }
        List<S> states = new ArrayList<>(model.getStates());
        Map<S, List<String>> access = accessSequences(model, inputs);
        Map<Integer, Map<String, String>> labels = new TreeMap<>();
        int mismatches = 0;
        try (LineProtocolAdapter a = descriptor.open()) {
            for (S s : states) {
                List<String> seq = access.get(s);
                if (seq == null) {
                    continue; // unreachable state
                }
                a.reset();
                S cur = model.getInitialState();
                for (String i : seq) {
                    StepResult r = a.step(Symbols.toWire(i));
                    String out = r instanceof StepResult.Status st ? descriptor.mapStatus(st.code())
                            : r instanceof StepResult.Refused ? AdapterDescriptor.OUT_REFUSED : AdapterDescriptor.OUT_NO_RESPONSE;
                    String expected = model.getOutput(cur, i);
                    if (!out.equals(expected)) {
                        mismatches++;
                        log.println("[ltsmin] replay mismatch at " + seq + ": model says " + expected + ", SUT answered " + out);
                    }
                    cur = model.getSuccessor(cur, i);
                }
                Map<String, String> observed = AdapterDescriptor.parseObserve(a.observe());
                Map<String, String> lab = new LinkedHashMap<>();
                for (Map.Entry<String, AdapterDescriptor.Readout> e : descriptor.readouts().entrySet()) {
                    // An empty readout means the SUT died on the access sequence (a crash sink): label it, don't abort.
                    String name = observed.isEmpty() ? AdapterDescriptor.OUT_NO_RESPONSE : e.getValue().stateOf(observed);
                    if (name == null) {
                        throw new IllegalStateException("state " + states.indexOf(s) + " (" + seq + "): OBSERVE field '"
                                + e.getValue().field() + "' = " + observed.get(e.getValue().field())
                                + " is not mapped by readout '" + e.getKey() + "'");
                    }
                    lab.put(e.getKey(), name);
                }
                labels.put(states.indexOf(s), Map.copyOf(lab));
            }
        }
        if (mismatches > 0) {
            log.println("[ltsmin] " + mismatches + " replay mismatch(es): the labels describe the SUT, the model may be stale");
        }
        return new StateLabels(Map.copyOf(labels), List.copyOf(descriptor.readouts().keySet()));
    }

    public void write(Path file) throws IOException {
        Map<String, Object> doc = new LinkedHashMap<>();
        doc.put("machines", machines);
        Map<String, Map<String, String>> byState = new TreeMap<>();
        labels.forEach((k, v) -> byState.put(String.valueOf(k), v));
        doc.put("labels", byState);
        Files.writeString(file, new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsString(doc) + "\n");
    }

    @SuppressWarnings("unchecked")
    public static StateLabels read(Path file) throws IOException {
        Map<String, Object> doc = new ObjectMapper().readValue(file.toFile(), Map.class);
        List<String> machines = (List<String>) doc.get("machines");
        Map<Integer, Map<String, String>> labels = new TreeMap<>();
        ((Map<String, Map<String, String>>) doc.get("labels")).forEach((k, v) -> labels.put(Integer.parseInt(k), Map.copyOf(v)));
        return new StateLabels(Map.copyOf(labels), List.copyOf(machines));
    }
}
