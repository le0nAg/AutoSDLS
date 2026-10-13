package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Set;

import net.automatalib.automaton.fsa.impl.CompactDFA;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;

class MonitorDfaTest {

    static final List<String> A0 = List.of("CREATE_SA(SPI_1)", "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)",
            "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)", "DELETE_SA(SPI_1)", "SET_ARSN(SPI_1)", "SET_ARSNW(SPI_1)");
    static final Set<String> OUT = Set.of("OK", "ERROR", "SA_INVALID_STATE", "NO_RESPONSE", "REFUSED");

    static MonitorDfa g5r() throws Exception {
        return MonitorDfa.compile(PropertyCatalogueTest.monitor("SA-G5.r"), null, Set.of(), A0, OUT);
    }

    @Test
    void adapterInitialAppliesOnlyToTrackersOfThatMachine() throws Exception {
        // EP-1 is a sa_lifecycle property; its .r variant is stateless (q0/BAD) and must not take the
        // adapter's sa_lifecycle initial state, while its .e variant (a tracker) must.
        List<String> a2 = List.of("START_SA(SPI_1)", "START_SA_BADMAC(SPI_1)");
        Set<String> outs = Set.of("OK", "AUTH_FAILED", "NO_RESPONSE", "REFUSED");
        MonitorDfa r = MonitorDfa.compile(PropertyCatalogueTest.monitor("EP-1.r"), "Unkeyed", Set.of(), a2, outs);
        assertEquals("q0", r.initial());
        MonitorDfa e = MonitorDfa.compile(PropertyCatalogueTest.monitor("EP-1.e"), "Unkeyed", Set.of(), a2, outs);
        assertEquals("Unkeyed", e.initial());
        assertThrows(IllegalArgumentException.class,
                () -> MonitorDfa.compile(PropertyCatalogueTest.monitor("EP-1.e"), "Nowhere", Set.of(), a2, outs));
    }

    @Test
    void singleStepSemantics() throws Exception {
        MonitorDfa m = g5r();
        assertEquals("Unkeyed", m.initial());
        MonitorDfa.Step bad = m.step("Unkeyed", "CREATE_SA(SPI_1)", "OK");
        assertEquals("BAD", bad.to());
        assertEquals("Unkeyed --CREATE_SA(SPI_1)/OK-> BAD", bad.fired().describe());

        assertEquals("Keyed", m.step("Unkeyed", "REKEY_SA(SPI_1, KEY_A)", "OK").to());        // tracker move
        assertEquals("Unkeyed", m.step("Unkeyed", "START_SA(SPI_1)", "SA_INVALID_STATE").to()); // unmatched pair stutters
        assertNull(m.step("Unkeyed", "START_SA(SPI_1)", "SA_INVALID_STATE").fired());
        assertEquals("DESYNC", m.step("Unkeyed", "START_SA(SPI_1)", "OK").to());              // foreign forbidden success
        assertEquals("Unkeyed", m.step("Unkeyed", "SET_ARSN(SPI_1)", "OK").to());             // input not in the DFA alphabet
        assertEquals("LOST", m.step("Keyed", "START_SA(SPI_1)", "NO_RESPONSE").to());
        assertEquals("LOST", m.step("Keyed", "START_SA(SPI_1)", "REFUSED").to());
        assertEquals("LOST", m.step("LOST", "REKEY_SA(SPI_1, KEY_A)", "OK").to());            // absorbing
        assertEquals("BAD", m.step("BAD", "REKEY_SA(SPI_1, KEY_A)", "OK").to());
        assertEquals("DESYNC", m.step("DESYNC", "CREATE_SA(SPI_1)", "OK").to());
    }

    @Test
    void initialStateIsOverridable() throws Exception {
        PropertySpec spec = PropertyCatalogueTest.monitor("SA-G5.r");
        MonitorDfa m = MonitorDfa.compile(spec, "Null", Set.of(), A0, OUT);
        assertEquals("Null", m.initial());
        assertEquals("Unkeyed", m.step("Null", "CREATE_SA(SPI_1)", "OK").to());
        assertThrows(IllegalArgumentException.class, () -> MonitorDfa.compile(spec, "Nowhere", Set.of(), A0, OUT));
    }

    @Test
    void unlessViolatedTurnsBadIntoDesync() throws Exception {
        PropertySpec e = PropertyCatalogueTest.monitor("SA-G5.e");
        MonitorDfa plain = MonitorDfa.compile(e, null, Set.of(), A0, OUT);
        assertEquals("Keyed~", plain.step("Keyed", "CREATE_SA(SPI_1)", "ERROR").to());         // taint on any output
        assertEquals("BAD", plain.step("Keyed~", "DELETE_SA(SPI_1)", "OK").to());
        assertEquals("BAD", plain.step("Operational~", "STOP_SA(SPI_1)", "SA_INVALID_STATE").to());
        assertEquals("Operational", plain.step("Keyed~", "START_SA(SPI_1)", "OK").to());       // re-sync

        MonitorDfa g6violated = MonitorDfa.compile(e, null, Set.of("SA-G6.r"), A0, OUT);
        MonitorDfa.Step s = g6violated.step("Keyed~", "DELETE_SA(SPI_1)", "OK");
        assertEquals("DESYNC", s.to());
        assertNotNull(s.fired());
        assertEquals("BAD", g6violated.step("Operational~", "STOP_SA(SPI_1)", "SA_INVALID_STATE").to()); // never confounded
    }

    @Test
    void compiledDfaOverInputsAndOutputsAgreesWithStep() throws Exception {
        MonitorDfa m = g5r();
        CompactDFA<String> d = m.dfa();
        assertEquals(A0.size() + OUT.size(), m.ioAlphabet().size());

        assertTrue(d.accepts(Word.fromList(List.of("REKEY_SA(SPI_1, KEY_A)", "OK", "START_SA(SPI_1)", "OK"))));
        assertFalse(d.accepts(Word.fromList(List.of("CREATE_SA(SPI_1)", "OK"))));
        assertFalse(d.accepts(Word.fromList(List.of("CREATE_SA(SPI_1)", "OK", "REKEY_SA(SPI_1, KEY_A)", "OK")))); // prefix-closed
        assertTrue(d.accepts(Word.fromList(List.of("START_SA(SPI_1)", "NO_RESPONSE", "CREATE_SA(SPI_1)", "OK"))));  // LOST accepts

        // Only BAD rejects, and BAD is absorbing.
        for (Integer s : d.getStates()) {
            String name = m.dfaStateNames().get(s);
            assertEquals(!"BAD".equals(name), d.isAccepting(s), name);
            if ("BAD".equals(name)) {
                for (String letter : m.ioAlphabet()) {
                    assertEquals(s, d.getSuccessor(s, letter));
                }
            }
        }

        // The DFA and step() are the same monitor.
        List<String> ins = List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)", "DELETE_SA(SPI_1)");
        List<String> outs = List.of("OK", "OK", "OK", "OK", "OK");
        java.util.List<String> word = new java.util.ArrayList<>();
        for (int i = 0; i < ins.size(); i++) {
            word.add(ins.get(i));
            word.add(outs.get(i));
            String viaDfa = m.dfaStateNames().get(d.getState(Word.fromList(word)));
            assertEquals(m.run(ins.subList(0, i + 1), outs.subList(0, i + 1)), viaDfa);
        }
        assertEquals("Null", m.run(ins, outs));
    }
}
