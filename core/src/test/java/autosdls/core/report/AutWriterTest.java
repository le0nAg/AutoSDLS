package autosdls.core.report;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import org.junit.jupiter.api.Test;

class AutWriterTest {

    /** Three states, partial transitions: exercises BFS numbering and the header counts. */
    private static CompactMealy<String, String> fixture() {
        CompactMealy<String, String> m = new CompactMealy<>(Alphabets.fromList(List.of("a", "b")));
        Integer s0 = m.addInitialState();
        Integer s1 = m.addState();
        Integer s2 = m.addState();
        m.addTransition(s0, "a", s1, "OK");
        m.addTransition(s0, "b", s0, "ERROR");
        m.addTransition(s1, "b", s2, "OK");
        m.addTransition(s2, "a", s0, "OK");
        return m;
    }

    @Test
    void rendersAldebaranAutWithBreadthFirstStateNumbers() {
        String aut = AutWriter.render(fixture(), fixture().getInputAlphabet());
        assertEquals("""
                des (0, 4, 3)
                (0, "a/OK", 1)
                (0, "b/ERROR", 0)
                (1, "b/OK", 2)
                (2, "a/OK", 0)
                """, aut);
    }

    @Test
    void deterministicForTheSameModel() {
        CompactMealy<String, String> m = fixture();
        assertEquals(AutWriter.render(m, m.getInputAlphabet()), AutWriter.render(m, m.getInputAlphabet()));
    }

    @Test
    void quotesAndBackslashesAreEscaped() {
        CompactMealy<String, String> m = new CompactMealy<>(Alphabets.fromList(List.of("i")));
        Integer s0 = m.addInitialState();
        m.addTransition(s0, "i", s0, "say \"hi\"");
        assertEquals("(0, \"i/say \\\"hi\\\"\", 0)",
                AutWriter.render(m, m.getInputAlphabet()).lines().skip(1).findFirst().orElseThrow());
    }
}
