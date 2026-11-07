package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import autosdls.core.Repo;
import org.junit.jupiter.api.Test;

class MonitorPremiseTest {

    private MonitorDfa compile(PropertySpec spec) {
        return MonitorDfa.compile(spec, null, Set.of(), spec.inputs(),
                Set.of("OK", "ERROR", "SA_INVALID_STATE", "NO_RESPONSE", "REFUSED"));
    }

    @Test
    void applyingAnotherFrameDoesNotConsumeTheCapture() throws Exception {
        MonitorDfa monitor = compile(PropertyCatalogueTest.monitor("DP-6"));
        List<String> inputs = new ArrayList<>(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)",
                "APPLY_VALID", "CAPTURE_FRAME", "APPLY_VALID", "PROC_CAPTURED"));
        assertNotEquals("BAD", monitor.run(inputs, Collections.nCopies(inputs.size(), "OK")));
        inputs.add("PROC_CAPTURED");
        assertEquals("BAD", monitor.run(inputs, Collections.nCopies(inputs.size(), "OK")));
    }

    @Test
    void acceptedCaptureStillCannotBeReplayedAfterRekey() throws Exception {
        MonitorDfa monitor = compile(PropertyCatalogueTest.monitor("DP-6"));
        List<String> inputs = List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)",
                "APPLY_VALID", "CAPTURE_FRAME", "PROC_CAPTURED", "STOP_SA(SPI_1)",
                "EXPIRE_SA(SPI_1)", "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "PROC_CAPTURED");
        assertEquals("BAD", monitor.run(inputs, Collections.nCopies(inputs.size(), "OK")));
    }

    @Test
    void identicalUploadsDoNotMakeFirstDeliveryAReplay() throws Exception {
        MonitorDfa monitor = compile(PropertyCatalogueTest.monitor("DP-6"));
        for (String upload : List.of("OTAR(KEY_A)", "OTAR_ALT(KEY_A)")) {
            List<String> inputs = new ArrayList<>(List.of("DEACTIVATE_KEY(KEY_A)", upload,
                    "ACTIVATE_KEY(KEY_A)", "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)",
                    "APPLY_VALID", "CAPTURE_FRAME", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)",
                    "DEACTIVATE_KEY(KEY_A)", upload, "ACTIVATE_KEY(KEY_A)",
                    "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "PROC_CAPTURED"));
            assertNotEquals("BAD", monitor.run(inputs, Collections.nCopies(inputs.size(), "OK")));
            inputs.add("PROC_CAPTURED");
            assertEquals("BAD", monitor.run(inputs, Collections.nCopies(inputs.size(), "OK")));
        }
        String state = monitor.step("FRESH", "PROC_CAPTURED", "ERROR").to();
        assertEquals("CONSUMED", monitor.step(state, "PROC_CAPTURED", "OK").to());
        state = monitor.step("CONSUMED", "CAPTURE_FRAME", "OK").to();
        assertEquals("CONSUMED", monitor.step(state, "PROC_CAPTURED", "OK").to());
    }

    @Test
    void rebuildRequiresTheKeyPremiseThroughoutTheChain() throws Exception {
        PropertySpec spec = PropertyCatalogue.load(Repo.root().resolve("catalogue/attacks/monitors"))
                .stream().filter(p -> p.monitorName().equals("AM-7.e")).findFirst().orElseThrow();
        MonitorDfa monitor = compile(spec);
        List<String> spine = List.of("DELETE_SA(SPI_1)", "CREATE_SA(SPI_1)",
                "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "PROC_VALID");
        for (String command : List.of("DEACTIVATE_KEY(KEY_A)", "DESTROY_KEY(KEY_A)",
                "OTAR(KEY_A)", "OTAR_ALT(KEY_A)", "REKEY_SA(SPI_1, KEY_B)")) {
            for (int at = 0; at < spine.size(); at++) {
                List<String> inputs = new ArrayList<>(spine);
                inputs.add(at, command);
                List<String> outputs = new ArrayList<>(Collections.nCopies(inputs.size(), "OK"));
                outputs.set(outputs.size() - 1, "SA_INVALID_STATE");
                assertNotEquals("BAD", monitor.run(inputs, outputs), command + " at " + at);
                outputs.set(at, "ERROR");
                assertEquals("BAD", monitor.run(inputs, outputs), command + " rejected at " + at);
            }
        }
    }

    @Test
    void abstractApplyAndReceiverProbesCannotProveTransmitterNonceReuse() throws Exception {
        PropertySpec spec = PropertyCatalogueTest.monitor("DP-7");
        assertFalse(spec.applicable(spec.inputs()));
        List<String> aeadInputs = new ArrayList<>(spec.inputs());
        aeadInputs.addAll(List.of("PROC_CT_BITFLIP", "PROC_IV_CHANGED", "PROC_IV_REUSED"));
        assertFalse(spec.applicable(aeadInputs));
    }

    @Test
    void rebuildFailureRequiresAnUninterruptedOperationalPremise() throws Exception {
        PropertySpec spec = PropertyCatalogue.load(Repo.root().resolve("catalogue/attacks/monitors"))
                .stream().filter(p -> p.monitorName().equals("AM-7.e")).findFirst().orElseThrow();
        MonitorDfa monitor = compile(spec);
        List<String> spine = List.of("DELETE_SA(SPI_1)", "CREATE_SA(SPI_1)",
                "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)");
        assertEquals("rebuilt", monitor.run(spine, Collections.nCopies(spine.size(), "OK")));
        assertEquals("BAD", monitor.step("rebuilt", "PROC_VALID", "SA_INVALID_STATE").to());
        assertEquals("live", monitor.step("rebuilt", "PROC_VALID", "OK").to());
        for (String command : List.of("STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)", "DELETE_SA(SPI_1)",
                "CREATE_SA(SPI_1)", "REKEY_SA(SPI_1, KEY_A)")) {
            String state = monitor.step("rebuilt", command, "OK").to();
            assertNotEquals("BAD", monitor.step(state, "PROC_VALID", "SA_INVALID_STATE").to(), command);
            state = monitor.step("rebuilt", command, "ERROR").to();
            assertEquals("BAD", monitor.step(state, "PROC_VALID", "SA_INVALID_STATE").to(), command);
        }
    }
}
