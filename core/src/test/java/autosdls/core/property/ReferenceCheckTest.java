package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;

class ReferenceCheckTest {

    static final Path CATALOGUE = autosdls.core.Repo.root().resolve("catalogue/reference-fsm.json");

    /** Two states, ping/pong with a bare name, plus a wildcard self-loop — the shapes of the real file. */
    static final String FSM = """
            {
              "protocol": "test",
              "partial": true,
              "machines": [
                {
                  "id": "m",
                  "initial_state": "A",
                  "states": ["A", "B"],
                  "transitions": [
                    {"from": "A", "input": "PING", "output": "OK", "to": "B",
                     "guards": ["key == Active"], "spec_ref": "355.1-B-1 §9.9.9"},
                    {"from": "B", "input": "PONG", "output": "OK", "to": "A", "spec_ref": "355.1-B-1 §9.9.9"},
                    {"from": "*", "input": "NOP", "output": "OK", "to": "self", "spec_ref": "355.1-B-1 §9.9.8"}
                  ]
                }
              ]
            }
            """;

    static List<ReferenceCheck.Machine> machines(String json, Path dir) throws Exception {
        Path f = dir.resolve("ref.json");
        Files.writeString(f, json);
        return ReferenceCheck.load(f);
    }

    /** A complete two-state model over the parametrised forms of the reference's bare names. */
    static CompactMealy<String, String> model(String pingOut, String pongOut) {
        CompactMealy<String, String> m = new CompactMealy<>(Alphabets.fromList(
                List.of("PING(KEY_A)", "PONG", "NOP")));
        Integer a = m.addInitialState(), b = m.addState();
        m.addTransition(a, "PING(KEY_A)", b, pingOut);
        m.addTransition(a, "PONG", a, "ERROR");          // unspecified pair: never compared
        m.addTransition(a, "NOP", a, "OK");
        m.addTransition(b, "PING(KEY_A)", b, "ERROR");   // unspecified pair: never compared
        m.addTransition(b, "PONG", a, pongOut);
        m.addTransition(b, "NOP", b, "OK");
        return m;
    }

    static ReferenceCheck.Result run(CompactMealy<String, String> m, List<String> order,
                                     List<ReferenceCheck.Machine> machines, Map<String, String> initial) {
        return ReferenceCheck.check("ref.json", machines, "model.dot", m,
                m.getInputAlphabet(), order, initial);
    }

    @Test
    void loadsTheCatalogue() throws Exception {
        List<ReferenceCheck.Machine> ms = ReferenceCheck.load(CATALOGUE);
        assertEquals(3, ms.size());
        assertEquals("sa_lifecycle", ms.get(0).id());
        assertTrue(ms.get(0).transitions().stream().anyMatch(t -> t.from().equals("*") && t.to().equals("self")));
        assertTrue(ms.get(1).states().contains("Pre-Activation"));
        assertTrue(ms.stream().allMatch(x -> x.transitions().stream().allMatch(t -> !t.specRef().isEmpty())));
    }

    @Test
    void rejectsBrokenReferenceFiles(@TempDir Path dir) throws Exception {
        assertEquals("reference FSM: machines[].states must be an array",
                assertThrows(Exception.class, () -> machines("{\"machines\": [{\"id\": \"m\"}]}", dir)).getMessage());
        assertEquals("m: transition to unknown state C",
                assertThrows(Exception.class, () -> machines("""
                        {"machines": [{"id": "m", "initial_state": "A", "states": ["A"],
                          "transitions": [{"from": "A", "input": "X", "output": "OK", "to": "C"}]}]}
                        """, dir)).getMessage());
    }

    @Test
    void conformingModelWithUnspecifiedPairsSkipped(@TempDir Path dir) throws Exception {
        ReferenceCheck.Result r = run(model("OK", "OK"), List.of(), machines(FSM, dir), Map.of());
        assertTrue(r.conforms());
        assertEquals(List.of(), r.findings());
        ReferenceCheck.MachineResult m = r.machines().get(0);
        assertEquals(List.of("PING(KEY_A)", "PONG", "NOP"), m.mapped());
        assertTrue(m.productStates() >= 2);   // (A,a) and (B,b) both reached
    }

    @Test
    void mismatchIsCitedWithClauseAndGuards(@TempDir Path dir) throws Exception {
        ReferenceCheck.Result r = run(model("ERROR", "OK"), List.of(), machines(FSM, dir), Map.of());
        assertFalse(r.conforms());
        assertEquals(1, r.findings().size());
        ReferenceCheck.Nonconformance f = r.findings().get(0);
        assertEquals("PING(KEY_A)", f.input());
        assertEquals("A", f.referenceState());
        assertEquals("B", f.referenceTo());
        assertEquals("OK", f.referenceOutput());
        assertEquals("ERROR", f.candidateOutput());
        assertEquals("355.1-B-1 §9.9.9", f.specRef());
        assertEquals(List.of("key == Active"), f.guards());
        assertFalse(f.dead());
        assertEquals(List.of(), f.prefix());   // disagreement at depth 0
    }

    @Test
    void noResponseMeansTheImplementationStopsResponding(@TempDir Path dir) throws Exception {
        ReferenceCheck.Result r = run(model("NO_RESPONSE", "OK"), List.of(), machines(FSM, dir), Map.of());
        assertEquals(1, r.findings().size());
        assertTrue(r.findings().get(0).dead());
    }

    @Test
    void walkStopsAtTheFirstDisagreement(@TempDir Path dir) throws Exception {
        // PING mismatches at depth 0; PONG would mismatch too, but (B,·) is never reached.
        ReferenceCheck.Result r = run(model("ERROR", "ERROR"), List.of(), machines(FSM, dir), Map.of());
        assertEquals(1, r.findings().size());
    }

    @Test
    void bareNameMapsToTheFirstAlphabetFileSymbol(@TempDir Path dir) throws Exception {
        // Model order puts the boundary variant first; the alphabet file's valid form must win.
        CompactMealy<String, String> m = new CompactMealy<>(Alphabets.fromList(
                List.of("PING(KEY_MASTER_MAX)", "PING(KEY_A)", "PONG", "NOP")));
        Integer a = m.addInitialState(), b = m.addState();
        m.addTransition(a, "PING(KEY_MASTER_MAX)", a, "ERROR");   // boundary probe: not the reference's symbol
        m.addTransition(a, "PING(KEY_A)", b, "OK");
        m.addTransition(a, "PONG", a, "OK");
        m.addTransition(a, "NOP", a, "OK");
        m.addTransition(b, "PING(KEY_MASTER_MAX)", b, "ERROR");
        m.addTransition(b, "PING(KEY_A)", b, "ERROR");
        m.addTransition(b, "PONG", a, "OK");
        m.addTransition(b, "NOP", b, "OK");
        ReferenceCheck.Result r = ReferenceCheck.check("ref.json", machines(FSM, dir), "model.dot", m,
                m.getInputAlphabet(), List.of("PING(KEY_A)", "PONG", "NOP"), Map.of());
        assertTrue(r.conforms());   // the ERROR answers sit on the boundary variant, out of scope
        assertEquals(List.of("PING(KEY_A)", "PONG", "NOP"), r.machines().get(0).mapped());
    }

    @Test
    void unmappedBaseNameIsReportedNotFailed(@TempDir Path dir) throws Exception {
        CompactMealy<String, String> m = new CompactMealy<>(Alphabets.fromList(List.of("PONG")));
        Integer a = m.addInitialState();
        m.addTransition(a, "PONG", a, "OK");
        ReferenceCheck.Result r = run(m, List.of(), machines(FSM, dir), Map.of());
        assertTrue(r.conforms());
        assertEquals(List.of("PING", "NOP"), r.machines().get(0).unmapped());   // transition order, deduped
    }

    @Test
    void validFormNotLearnedLeavesTheProcedureUnmapped(@TempDir Path dir) throws Exception {
        // A boundary-only model (the only PING is the max variant) must not have the reference's
        // bare PING pinned on it: refusing the boundary value is specified, citing §9.9.9 for it
        // would be a false non-conformance.
        CompactMealy<String, String> m = new CompactMealy<>(Alphabets.fromList(List.of("PING(KEY_MASTER_MAX)")));
        Integer a = m.addInitialState();
        m.addTransition(a, "PING(KEY_MASTER_MAX)", a, "ERROR");
        ReferenceCheck.Result r = ReferenceCheck.check("ref.json", machines(FSM, dir), "model.dot", m,
                m.getInputAlphabet(), List.of("PING(KEY_A)", "PONG", "NOP"), Map.of());
        assertTrue(r.conforms());
        assertEquals(0, r.machines().get(0).mapped().size());
        assertTrue(r.machines().get(0).unmapped().contains("PING (valid form PING(KEY_A) not learned)"));
    }

    @Test
    void initialOverrideAndItsTypos(@TempDir Path dir) throws Exception {
        List<ReferenceCheck.Machine> ms = machines(FSM, dir);
        // PONG mismatches; the override moves the start pair to B, so the same disagreement
        // surfaces at depth 0 instead of one agreeing PING later.
        ReferenceCheck.Result plain = run(model("OK", "ERROR"), List.of(), ms, Map.of());
        assertEquals(1, plain.findings().size());
        assertEquals(List.of("PING(KEY_A)"), plain.findings().get(0).prefix());
        ReferenceCheck.Result fromB = run(model("OK", "ERROR"), List.of(), ms, Map.of("m", "B"));
        assertEquals(1, fromB.findings().size());
        assertEquals(List.of(), fromB.findings().get(0).prefix());
        assertEquals("B", fromB.initial().get("m"));
        assertEquals("override", fromB.machines().get(0).initialSource());
        IllegalArgumentException e = assertThrows(IllegalArgumentException.class,
                () -> run(model("OK", "OK"), List.of(), ms, Map.of("m", "C")));
        assertTrue(e.getMessage().contains("not one of"));
    }

    @Test
    void jsonAndPrintCarryTheCitation(@TempDir Path dir) throws Exception {
        ReferenceCheck.Result r = run(model("ERROR", "OK"), List.of(), machines(FSM, dir), Map.of());
        Map<String, Object> doc = r.toJson();
        assertEquals(Boolean.FALSE, doc.get("conforms"));
        @SuppressWarnings("unchecked")
        Map<String, Object> machine = ((List<Map<String, Object>>) doc.get("machines")).get(0);
        assertEquals("m", machine.get("machine"));
        assertNotNull(machine.get("findings"));
        java.io.ByteArrayOutputStream buf = new java.io.ByteArrayOutputStream();
        r.print(new java.io.PrintStream(buf, true, java.nio.charset.StandardCharsets.UTF_8));
        String out = buf.toString(java.nio.charset.StandardCharsets.UTF_8);
        assertTrue(out.contains("NON-CONFORMANT"));
        assertTrue(out.contains("355.1-B-1 §9.9.9"));
        assertTrue(out.contains("guards: [key == Active]"));
        assertTrue(out.contains("CONFORMS") || out.contains("NON-CONFORMANT"));
    }
}
