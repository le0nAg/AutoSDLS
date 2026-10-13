package autosdls.core.property;

import java.util.Collection;
import java.util.List;

/**
 * One <em>monitor</em> of the property catalogue in spec form ({@code catalogue/properties/*.yaml},
 * design in {@code notes/tracker-dfas.md}): a property without variants is one monitor, a
 * property with {@code variants: {r, e}} is two ({@code SA-G5.r}, {@code SA-G5.e}).
 * Transitions are on {@code (input, output)} pairs; the split into a DFA over {@code I ∪ O} is
 * {@link MonitorDfa}'s job.
 */
public record PropertySpec(String monitorName,
                           String propertyId,
                           String variant,        // "r", "e" or null
                           String title,
                           String klass,          // COMP | SEC | BOTH
                           String machine,        // sa_lifecycle | key_lifecycle | stateless | ...
                           List<String> specRef,
                           String nl,
                           String ltl,
                           List<String> inputs,   // inputs the DFA reacts to; others stutter
                           List<String> requires, // applicability: at least one must be in the run alphabet
                           List<String> states,
                           String initial,        // the file's default; the adapter may override
                           String bad,
                           List<Transition> transitions) {

    /** Sinks shared by every monitor (README "Semantics"). */
    public static final String BAD = "BAD";
    public static final String DESYNC = "DESYNC";
    public static final String LOST = "LOST";

    /** Outputs that send every DFA to {@code LOST}: the query died, nothing can be concluded. */
    public static final List<String> LOST_OUTPUTS = List.of("NO_RESPONSE", "REFUSED");

    /**
     * A spec-form transition. {@code unlessViolated} names a monitor (e.g. {@code SA-G3.r}); when
     * that monitor is violated on the run, this edge leads to {@code DESYNC} instead of {@code to}.
     */
    public record Transition(String from, String in, OutPattern out, String to, String unlessViolated) {

        /** The witness edge as the Python checker prints it: {@code Keyed --CREATE_SA(SPI_1)/*-> BAD}. */
        public String describe() {
            return from + " --" + in + "/" + out.spec() + "-> " + to;
        }
    }

    public boolean isEffectVariant() {
        return "e".equals(variant);
    }

    /** {@code NOT_APPLICABLE} unless at least one trigger input is in the run alphabet — never a vacuous HOLDS. */
    public boolean applicable(Collection<String> runInputs) {
        for (String r : requires) {
            if (runInputs.contains(r)) {
                return true;
            }
        }
        return false;
    }

    public static boolean isLostOutput(String output) {
        return LOST_OUTPUTS.contains(output);
    }
}
