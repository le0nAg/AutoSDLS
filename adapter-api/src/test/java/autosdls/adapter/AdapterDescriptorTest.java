package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;

class AdapterDescriptorTest {

    @Test
    void loadsTemplate() throws Exception {
        AdapterDescriptor d = TemplateHarness.descriptor();
        assertEquals("template", d.name());
        assertEquals(1, d.protocol());
        assertEquals("OK", d.mapStatus(0));
        assertEquals("SA_INVALID_STATE", d.mapStatus(-57));
        assertEquals("ERROR", d.mapStatus(-999));
        assertTrue(d.fatalCodes().isEmpty());
    }

    @Test
    void fatalCodeAbortsAndDuplicateCodeRejected() {
        AdapterDescriptor d = AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "fatal", List.of(-63)));
        assertThrows(AdapterException.class, () -> d.mapStatus(-63));

        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0), "ERROR", List.of(0)), "default", "ERROR")));
    }

    @Test
    void initialStatesAreOptionalAndDeclaredPerMachine() {
        AdapterDescriptor none = AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR"));
        assertTrue(none.initialStates().isEmpty());

        AdapterDescriptor d = AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR",
                "initial", Map.of("sa_lifecycle", "Unkeyed", "key_lifecycle", "Active")));
        assertEquals("Unkeyed", d.initialStates().get("sa_lifecycle"));
        assertEquals("Active", d.initialStates().get("key_lifecycle"));

        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "initial", "Unkeyed")));
    }

    @Test
    void readoutMapsObserveFieldsToMachineStates() {
        AdapterDescriptor d = AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "readout", Map.of("sa_lifecycle", Map.of("field", "sa_state", "values", Map.of(0, "Null", 1, "Unkeyed", -1, "Null")),
                                  "key_lifecycle", Map.of("field", "key_a", "values", Map.of(1, "Active")))));
        Map<String, String> observed = AdapterDescriptor.parseObserve("FSR alarm=0 bad_sn=0 sa_state=1 key_a=1");
        assertEquals("1", observed.get("sa_state"));
        assertEquals("Unkeyed", d.readouts().get("sa_lifecycle").stateOf(observed));
        assertEquals("Active", d.readouts().get("key_lifecycle").stateOf(observed));
        assertEquals("Null", d.readouts().get("sa_lifecycle").stateOf(Map.of("sa_state", "-1")));
        assertEquals(null, d.readouts().get("sa_lifecycle").stateOf(Map.of("sa_state", "7")), "unmapped raw value");
        assertTrue(AdapterDescriptor.parseObserve("UNSUPPORTED").isEmpty());

        // readout without observe: fsr, or without field/values, is rejected
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR",
                "readout", Map.of("sa_lifecycle", Map.of("field", "sa_state", "values", Map.of(0, "Null"))))));
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "readout", Map.of("sa_lifecycle", Map.of("field", "sa_state")))));
    }

    @Test
    void parsesTypedInvariantTemplates() {
        AdapterDescriptor d = AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "invariants", List.of(
                        Map.of("id", "B", "template", "bound", "field", "log_count", "limit", 50),
                        Map.of("id", "C", "template", "conservation", "fields", List.of("rs", "log_count"), "value", 50),
                        Map.of("id", "M", "template", "monotone", "field", "rs", "direction", "down"),
                        Map.of("id", "R", "template", "reset_equals", "field", "pkt_length"))));
        assertEquals(4, d.invariants().size());
        assertEquals("bound", d.invariants().get(0).template());
        assertEquals(50, d.invariants().get(0).limit());
        assertEquals(List.of("log_count"), d.invariants().get(0).fields());
        assertEquals(List.of("rs", "log_count"), d.invariants().get(1).fields());
        assertEquals(50, d.invariants().get(1).value());
        assertEquals("down", d.invariants().get(2).direction());
        assertEquals("reset_equals", d.invariants().get(3).template());

        // wrong shapes are rejected with the file's naming style, and invariants need observe: fsr
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "invariants", List.of(Map.of("id", "B", "template", "bound", "field", "c")))), "bound without limit");
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "invariants", List.of(Map.of("id", "C", "template", "conservation", "fields", List.of("a"), "value", 1)))), "one field");
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "invariants", List.of(Map.of("id", "M", "template", "monotone", "field", "a", "direction", "sideways")))), "bad direction");
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR", "observe", "fsr",
                "invariants", List.of(Map.of("id", "?", "template", "quadratic", "field", "a")))), "unknown template");
        assertThrows(AdapterException.class, () -> AdapterDescriptor.parse(null, Map.of(
                "name", "x", "protocol", 1, "command", List.of("true"),
                "outputs", Map.of("OK", List.of(0)), "default", "ERROR",
                "invariants", List.of(Map.of("id", "B", "template", "bound", "field", "c", "limit", 1)))), "needs observe");
    }

    @Test
    void validatesOutputsAgainstAlphabet() throws Exception {
        AdapterDescriptor d = TemplateHarness.descriptor();
        assertThrows(AdapterException.class, () -> d.validateAgainst(List.of("OK", "ERROR")));
        d.validateAgainst(List.of("OK", "SA_INVALID_STATE", "KEY_INVALID_STATE", "BAD_SPI", "AUTH_FAILED",
                "ANTIREPLAY_FAIL", "SVC_TYPE_INVALID", "MALFORMED", "ERROR"));
    }
}
