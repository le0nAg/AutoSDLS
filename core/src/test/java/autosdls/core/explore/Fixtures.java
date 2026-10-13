package autosdls.core.explore;

import java.util.List;

import autosdls.core.config.RunConfig;
import de.learnlib.driver.simulator.MealySimulatorSUL;
import de.learnlib.sul.SUL;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;

/** Small Mealy machines with one known blind spot each. */
final class Fixtures {

    private Fixtures() {}

    /** {@code n} states (0 initial); every transition not listed is an {@code OK} self-loop. */
    static CompactMealy<String, String> mealy(List<String> inputs, int n, Object[]... transitions) {
        var m = new CompactMealy<String, String>(Alphabets.fromList(inputs));
        m.addInitialState();
        for (int i = 1; i < n; i++) m.addState();
        for (Object[] t : transitions) {
            m.addTransition((Integer) t[0], (String) t[1], (Integer) t[2], (String) t[3]);
        }
        for (int s = 0; s < n; s++) {
            for (String i : inputs) {
                if (m.getTransition(s, i) == null) m.addTransition(s, i, s, "OK");
            }
        }
        return m;
    }

    static Object[] t(int from, String input, int to, String output) {
        return new Object[] {from, input, to, output};
    }

    /** The one-state hypothesis that answers {@code OK} to everything. */
    static CompactMealy<String, String> allOk(List<String> inputs) {
        return mealy(inputs, 1);
    }

    static SUL<String, String> sul(CompactMealy<String, String> m) {
        return new MealySimulatorSUL<>(m);
    }

    static RunConfig.Exploration settings(String... strategies) {
        RunConfig.Exploration x = new RunConfig.Exploration();
        x.enabled = true;
        x.strategies = new java.util.ArrayList<>(List.of(strategies));
        return x;
    }
}
