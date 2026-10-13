package autosdls.core.property;

import java.io.IOException;
import java.io.PrintStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.word.Word;

import autosdls.adapter.Symbols;

/**
 * Conformance of a learned model against the reference lifecycle FSM
 * ({@code catalogue/reference-fsm.json}): per machine, every transition the standard specifies
 * must hold in the learned model wherever the machine applies. This layers a spec-side verdict
 * under the catalogue monitors: a monitor says the model breaks a property, this says the model
 * disagrees with a cited clause of 355.1-B-1.
 *
 * <p>The relation is scoped per machine, the way {@code autosdls diff} scopes a twin comparison:
 * a breadth-first walk of (reference state, learned state) pairs starts at the machine's initial
 * state ({@code --initial}/{@code adapter.yaml initial_states} override; the file's
 * {@code initial_state} otherwise — adapters that pre-load a lifecycle document it there, same
 * convention as the tracker DFAs), follows only inputs the machine specifies, and compares the
 * outputs. A disagreement is recorded with the reference transition's {@code spec_ref} and
 * guards, and the walk does not continue past it (the pair is no longer comparable). The
 * reference is partial by declaration ({@code "partial": true}, happy path only): a
 * (state, input) pair it does not specify imposes no requirement and is not followed.
 *
 * <p>Reference inputs are bare procedure names ({@code DEACTIVATE_KEY}); learned symbols are
 * parametrised ({@code DEACTIVATE_KEY(KEY_A)}). A bare name maps to the alphabet file's first
 * symbol of that base name — the catalogue orders each base name's valid form (A0/B0/C0) before
 * its parameter, integrity and boundary variants, which are deliberately precondition-violating
 * and outside the specified happy path. A run that did not learn the valid form (e.g. a
 * boundary-only batch) leaves the procedure unmapped rather than pinning the reference on a
 * variant: refusing a master-range key id is itself specified (§5.4.2), so mapping the bare name
 * to {@code OTAR(KEY_MASTER_MAX)} would cite a clause against correct behaviour. Base names the
 * alphabet file does not list fall back to the first model symbol of that name; names with no
 * candidate at all are reported unmapped, not failed.
 *
 * <p>Guards are prose; they are quoted in findings, not evaluated. Machine-local guards
 * ({@code sa == Unkeyed}) hold by construction on the reference side of each pair; cross-machine
 * guards ({@code key_lifecycle[new_key] == Active}) are exactly the ones a static check cannot
 * discharge, so a finding whose guard list is non-empty is conditional on that guard holding.
 */
public final class ReferenceCheck {

    private ReferenceCheck() {}

    /** One specified transition: {@code from --input/output--> to} with its clause and guards. */
    public record Transition(String from, String input, String output, String to,
                             List<String> guards, String specRef) {}

    /** A (reference state, learned state) pair; the BFS key of the scoped relation. */
    private record Key<S>(String ref, S cand) {}

    private record Pair<S>(Key<S> key, Word<String> access) {}

    /** {@code from: "*"} applies from every state; {@code to: "self"} stays in the source state. */
    public record Machine(String id, String initialState, List<String> states, List<Transition> transitions) {}

    /**
     * @param prefix          the access sequence that reached the pair (shortest agreeing word)
     * @param prefixOutputs   the learned (equally: reference) outputs along the prefix
     * @param referenceOutput the specified output; {@code null} only if the model lacks the edge
     */
    public record Nonconformance(String machine, List<String> prefix, List<String> prefixOutputs, String input,
                                 String referenceOutput, String candidateOutput, String referenceState,
                                 String referenceTo, String specRef, List<String> guards) {
        /** The implementation stopped responding where the standard prescribes an answer. */
        public boolean dead() { return "NO_RESPONSE".equals(candidateOutput); }

        public String trace() {
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < prefix.size(); i++) {
                if (i > 0) b.append(" · ");
                b.append(prefix.get(i)).append('/').append(prefixOutputs.get(i));
            }
            return b.append(prefix.isEmpty() ? "ε" : "").append(' ').append(input).toString().trim();
        }
    }

    /** Per-machine outcome: what was compared and what disagreed. */
    public record MachineResult(String machine, String initial, String initialSource, List<String> mapped,
                                List<String> unmapped, int productStates, List<Nonconformance> findings) {
        public boolean conforms() { return findings.isEmpty(); }
    }

    /** @param initial the machine -> start state actually used (overrides included) */
    public record Result(String reference, String candidate, Map<String, String> initial,
                         List<MachineResult> machines, int productStates) {
        public boolean conforms() { return machines.stream().allMatch(MachineResult::conforms); }

        public List<Nonconformance> findings() {
            return machines.stream().flatMap(m -> m.findings().stream()).toList();
        }

        public void print(PrintStream out) {
            out.println("reference: " + reference + " vs " + candidate + " — " + machines.size() + " machine(s)");
            for (MachineResult m : machines) {
                out.printf("  %-14s initial %s (%s) — %d mapped input(s)%s%n", m.machine(), m.initial(),
                        m.initialSource(), m.mapped().size(),
                        m.unmapped().isEmpty() ? "" : ", unmapped: " + m.unmapped());
                if (m.conforms()) {
                    out.println("      CONFORMS on the specified transitions (" + m.productStates() + " product states)");
                    continue;
                }
                out.println("      NON-CONFORMANT: " + m.findings().size() + " finding(s) (" + m.productStates() + " product states)");
                for (Nonconformance f : m.findings()) {
                    out.printf("        after %-40s [%s %s, %s]%n", f.trace(), f.machine(), f.referenceState(),
                            candidate);
                    out.printf("          %s:  reference %s -> %s  |  model %s%s%n", f.input(), f.referenceOutput(),
                            f.referenceTo(), f.candidateOutput(), f.dead() ? "  (implementation stops responding)" : "");
                    out.printf("            spec %s%s%n", f.specRef(),
                            f.guards().isEmpty() ? "" : "  guards: " + f.guards());
                }
            }
        }

        public Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("reference", reference);
            m.put("candidate", candidate);
            m.put("initial", initial);
            m.put("conforms", conforms());
            m.put("product_states", productStates);
            List<Map<String, Object>> ms = new ArrayList<>();
            for (MachineResult r : machines) {
                Map<String, Object> e = new LinkedHashMap<>();
                e.put("machine", r.machine());
                e.put("initial", r.initial());
                e.put("mapped_inputs", r.mapped());
                e.put("unmapped_inputs", r.unmapped());
                e.put("conforms", r.conforms());
                e.put("product_states", r.productStates());
                List<Map<String, Object>> fs = new ArrayList<>();
                for (Nonconformance f : r.findings()) {
                    Map<String, Object> x = new LinkedHashMap<>();
                    x.put("machine", f.machine());
                    x.put("prefix", f.prefix());
                    x.put("prefix_outputs", f.prefixOutputs());
                    x.put("input", f.input());
                    x.put("reference_output", f.referenceOutput());
                    x.put("candidate_output", f.candidateOutput());
                    x.put("reference_state", f.referenceState());
                    x.put("reference_to", f.referenceTo());
                    x.put("spec_ref", f.specRef());
                    x.put("guards", f.guards());
                    x.put("dead", f.dead());
                    fs.add(x);
                }
                e.put("findings", fs);
                ms.add(e);
            }
            m.put("machines", ms);
            return m;
        }
    }

    /** Reads {@code reference-fsm.json}: {@code machines[]/{id, initial_state, states, transitions[]}}. */
    public static List<Machine> load(Path json) throws IOException {
        JsonNode root = new ObjectMapper().readTree(Files.newInputStream(json));
        List<Machine> out = new ArrayList<>();
        for (JsonNode mn : requireArray(root.get("machines"), "machines")) {
            String id = requireText(mn.get("id"), "machines[].id");
            List<String> states = new ArrayList<>();
            for (JsonNode s : requireArray(mn.get("states"), "machines[].states")) states.add(s.asText());
            String initial = requireText(mn.get("initial_state"), "machines[].initial_state");
            if (!states.contains(initial)) {
                throw new IOException(id + ": initial_state " + initial + " is not one of " + states);
            }
            List<Transition> ts = new ArrayList<>();
            for (JsonNode tn : requireArray(mn.get("transitions"), "machines[].transitions")) {
                String from = requireText(tn.get("from"), "transitions[].from");
                String to = requireText(tn.get("to"), "transitions[].to");
                if (!from.equals("*") && !states.contains(from)) {
                    throw new IOException(id + ": transition from unknown state " + from);
                }
                if (!to.equals("self") && !states.contains(to)) {
                    throw new IOException(id + ": transition to unknown state " + to);
                }
                List<String> guards = new ArrayList<>();
                if (tn.get("guards") != null) for (JsonNode g : tn.get("guards")) guards.add(g.asText());
                ts.add(new Transition(from, requireText(tn.get("input"), "transitions[].input"),
                        requireText(tn.get("output"), "transitions[].output"), to, List.copyOf(guards),
                        tn.get("spec_ref") == null ? "" : tn.get("spec_ref").asText()));
            }
            out.add(new Machine(id, initial, List.copyOf(states), ts));
        }
        return out;
    }

    private static JsonNode requireArray(JsonNode n, String what) throws IOException {
        if (n == null || !n.isArray()) throw new IOException("reference FSM: " + what + " must be an array");
        return n;
    }

    private static String requireText(JsonNode n, String what) throws IOException {
        if (n == null || !n.isTextual()) throw new IOException("reference FSM: " + what + " must be a string");
        return n.asText();
    }

    /**
     * @param modelInputs    the learned model's input alphabet
     * @param alphabetOrder  the alphabet file's symbol order (valid forms first); symbols absent
     *                       from it rank after, in model order; may be empty
     * @param initial        machine -> start state overrides ({@code --initial}, adapter.yaml)
     */
    public static <S, T> Result check(String refName, List<Machine> machines, String candName,
                                      MealyMachine<S, String, T, String> model, Collection<String> modelInputs,
                                      List<String> alphabetOrder, Map<String, String> initial) {
        List<MachineResult> results = new ArrayList<>();
        Map<String, String> usedInitial = new LinkedHashMap<>();
        int productStates = 0;
        for (Machine machine : machines) {
            String start = initial.containsKey(machine.id()) ? initial.get(machine.id()) : machine.initialState();
            if (!machine.states().contains(start)) {
                throw new IllegalArgumentException(machine.id() + ": initial state " + start
                        + " is not one of " + machine.states() + " (check --initial / adapter initial_states)");
            }
            usedInitial.put(machine.id(), start);

            Map<String, String> mapped = new LinkedHashMap<>();   // base input -> learned symbol
            List<String> unmapped = new ArrayList<>();
            java.util.Set<String> inModel = new LinkedHashSet<>(modelInputs);
            for (String base : machineBaseInputs(machine)) {
                String valid = null;   // the alphabet file's first symbol of this base name = its valid form
                for (String s : alphabetOrder) {
                    if (Symbols.baseName(s).equals(base)) {
                        valid = s;
                        break;
                    }
                }
                if (valid != null) {
                    if (inModel.contains(valid)) mapped.put(base, valid);
                    else unmapped.add(base + " (valid form " + valid + " not learned)");
                    continue;
                }
                String best = null;   // alphabet file does not know this base name: first model symbol
                for (String s : modelInputs) {
                    if (Symbols.baseName(s).equals(base)) {
                        best = s;
                        break;
                    }
                }
                if (best == null) unmapped.add(base); else mapped.put(base, best);
            }

            Map<String, Map<String, Transition>> table = new LinkedHashMap<>();
            for (Transition t : machine.transitions()) {
                table.computeIfAbsent(t.from(), k -> new LinkedHashMap<>()).put(t.input(), t);
            }
            for (String state : machine.states()) {   // specific transitions win over "*"
                Map<String, Transition> wild = table.get("*");
                Map<String, Transition> own = table.computeIfAbsent(state, k -> new LinkedHashMap<>());
                if (wild != null) for (Map.Entry<String, Transition> e : wild.entrySet()) own.putIfAbsent(e.getKey(), e.getValue());
            }

            List<Nonconformance> findings = new ArrayList<>();
            Set<Key<S>> seen = new LinkedHashSet<>();
            Deque<Pair<S>> queue = new ArrayDeque<>();
            queue.add(new Pair(new Key(start, model.getInitialState()), Word.epsilon()));
            int states = 0;
            while (!queue.isEmpty()) {
                Pair<S> p = queue.poll();
                if (!seen.add(p.key())) continue;
                states++;
                Word<String> w = p.access();
                for (Map.Entry<String, String> e : mapped.entrySet()) {
                    Transition t = table.get(p.key().ref()).get(e.getKey());
                    if (t == null) continue;   // unspecified for this state: partial reference
                    String symbol = e.getValue();
                    T edge = model.getTransition(p.key().cand(), symbol);
                    String candOut = edge == null ? null : model.getTransitionOutput(edge);
                    String to = t.to().equals("self") ? p.key().ref() : t.to();
                    if (candOut == null || !candOut.equals(t.output())) {
                        findings.add(new Nonconformance(machine.id(), w.asList(),
                                model.computeOutput(w).asList(), symbol, t.output(),
                                String.valueOf(candOut), p.key().ref(), to, t.specRef(), t.guards()));
                        continue;   // past a disagreement the pair is no longer comparable
                    }
                    Key next = new Key(to, model.getSuccessor(edge));
                    if (!seen.contains(next)) queue.add(new Pair(next, w.append(symbol)));
                }
            }
            productStates += states;
            results.add(new MachineResult(machine.id(), start,
                    initial.containsKey(machine.id()) ? "override" : "reference file",
                    List.copyOf(mapped.values()), unmapped, states, List.copyOf(findings)));
        }
        return new Result(refName, candName, usedInitial, List.copyOf(results), productStates);
    }

    private static Set<String> machineBaseInputs(Machine m) {
        Set<String> bases = new LinkedHashSet<>();
        for (Transition t : m.transitions()) bases.add(t.input());
        return bases;
    }
}
