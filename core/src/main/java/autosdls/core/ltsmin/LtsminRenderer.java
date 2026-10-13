package autosdls.core.ltsmin;

import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import net.automatalib.automaton.transducer.MealyMachine;

/**
 * Renders a monitor's readout clauses ({@link LtsminClause}) into one LTSmin LTL formula over the
 * edge labels {@code input}, {@code output} and one label per tracked machine carrying the readout
 * of the target state (written by {@link ReadoutLtsmin}).
 * <p>
 * Semantics of LTSmin's {@code --ltl-semantics=ltsmin} on a Mealy machine (checked empirically on
 * the A0 gate model): position 0 is the first transition, {@code X} the next one, atoms refer to
 * that transition's labels. The readout before a step is therefore the machine label of the
 * previous transition, and a clause renders as
 * <pre>  [] (BEFORE -> X (input == "i" -> THEN))  [&& (input == "i" -> THEN)  if the initial readout matches `when`]</pre>
 * with BEFORE a conjunction of machine atoms and THEN a conjunction of the output atom and the
 * machine atoms of {@code then}. A monitor is the conjunction of its clauses: one LTSmin call.
 */
public final class LtsminRenderer {

    private final Set<String> inputs;
    private final Map<String, String> initialLabels;
    private final List<String> machines;

    public <S, T> LtsminRenderer(MealyMachine<S, String, T, String> model, Collection<String> inputs, StateLabels labels) {
        this.inputs = new LinkedHashSet<>(inputs);
        this.machines = labels.machines();
        List<S> states = new ArrayList<>(model.getStates());
        this.initialLabels = labels.of(states.indexOf(model.getInitialState()));
    }

    public List<String> machines() { return machines; }
    public Map<String, String> initialLabels() { return initialLabels; }

    /** The machines a clause needs that no readout provides; empty if the clause is renderable. */
    public Set<String> missingMachines(LtsminClause c) {
        Set<String> need = new LinkedHashSet<>(c.when().keySet());
        need.addAll(c.then().keySet());
        need.remove(LtsminClause.OUTPUT);
        need.removeAll(machines);
        return need;
    }

    static String atom(String register, String value) {
        boolean neg = value.startsWith("!");
        String a = register + " == \"" + (neg ? value.substring(1) : value) + "\"";
        return neg ? "!(" + a + ")" : a;
    }

    private static String conjunction(Map<String, String> cond) {
        List<String> atoms = cond.entrySet().stream().map(e -> atom(e.getKey(), e.getValue())).toList();
        return atoms.isEmpty() ? "true" : atoms.size() == 1 ? atoms.get(0) : "(" + String.join(" && ", atoms) + ")";
    }

    private static boolean initialMatches(Map<String, String> init, Map<String, String> when) {
        return when.entrySet().stream().allMatch(e -> e.getValue().equals(init.get(e.getKey())));
    }

    /** {@code NO_RESPONSE}/{@code REFUSED} are the core's sink outputs (PROTOCOL.md §2): the query is lost from
     * that step on, every later output is the sink again. The tracker DFAs go to the accepting LOST state;
     * here every {@code then} is satisfied by a lost step, so nothing after a refusal is judged either. */
    static final String LOST = "(" + String.join(" || ", autosdls.core.property.PropertySpec.LOST_OUTPUTS.stream()
            .map(o -> "output == \"" + o + "\"").toList()) + ")";

    /** The formula of one clause, or {@code null} if its input is not in the model's alphabet. */
    public String render(LtsminClause c) {
        if (!inputs.contains(c.input())) {
            return null;
        }
        String step = "(input == \"" + c.input() + "\" -> (" + LOST + " || " + conjunction(c.then()) + "))";
        if (c.when().isEmpty()) {
            return "[] " + step;
        }
        String f = "[] (" + conjunction(c.when()) + " -> X " + step + ")";
        if (initialMatches(initialLabels, c.when())) {
            f = "(" + f + ") && " + step;
        }
        return f;
    }

    /** The conjunction of the renderable clauses, or {@code null} if none is. */
    public String renderMonitor(List<LtsminClause> clauses) {
        List<String> parts = new ArrayList<>();
        for (LtsminClause c : clauses) {
            if (!missingMachines(c).isEmpty()) continue;
            String f = render(c);
            if (f != null) parts.add("(" + f + ")");
        }
        return parts.isEmpty() ? null : String.join(" && ", parts);
    }

    public String describeLabels() {
        return machines.stream().map(m -> m + "=" + initialLabels.getOrDefault(m, "?")).collect(Collectors.joining(","));
    }
}
