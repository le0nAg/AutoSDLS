package autosdls.core.property;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

import autosdls.core.Repo;
import org.junit.jupiter.api.Test;

class RotationMonitorTest {

    private static final List<String> ROTATION = List.of(
            "DEACTIVATE_KEY(KEY_A)", "OTAR(KEY_A)", "ACTIVATE_KEY(KEY_A)",
            "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "PROC_VALID",
            "APPLY_VALID", "CAPTURE_FRAME", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)",
            "DEACTIVATE_KEY(KEY_A)", "OTAR_ALT(KEY_A)", "ACTIVATE_KEY(KEY_A)",
            "SET_ARSN(SPI_1)", "REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)",
            "APPLY_VALID", "PROC_VALID", "PROC_CAPTURED");

    private MonitorDfa monitor() throws Exception {
        PropertySpec spec = PropertyCatalogue.load(Repo.root().resolve("catalogue/attacks/monitors"))
                .stream().filter(p -> p.monitorName().equals("AM-6")).findFirst().orElseThrow();
        return MonitorDfa.compile(spec, null, Set.of(), spec.inputs(),
                Set.of("OK", "AUTH_FAILED", "ERROR", "NO_FRAME", "NO_RESPONSE", "REFUSED"));
    }

    @Test
    void rejectsOldKeyAcceptanceOnlyAfterNewTrafficWorks() throws Exception {
        List<String> outputs = new ArrayList<>(Collections.nCopies(ROTATION.size(), "OK"));
        assertEquals("BAD", monitor().run(ROTATION, outputs));
        outputs.set(outputs.size() - 1, "AUTH_FAILED");
        assertNotEquals("BAD", monitor().run(ROTATION, outputs));
        outputs.set(outputs.size() - 1, "OK");
        outputs.set(outputs.size() - 2, "ERROR");
        assertNotEquals("BAD", monitor().run(ROTATION, outputs));
    }

    @Test
    void failedOrSkippedPrerequisiteCannotBecomeRotationEvidence() throws Exception {
        for (int i = 0; i < ROTATION.size() - 1; i++) {
            List<String> outputs = new ArrayList<>(Collections.nCopies(ROTATION.size(), "OK"));
            outputs.set(i, "ERROR");
            assertNotEquals("BAD", monitor().run(ROTATION, outputs), "failed step " + i);
            List<String> inputs = new ArrayList<>(ROTATION);
            inputs.remove(i);
            assertNotEquals("BAD", monitor().run(inputs, Collections.nCopies(inputs.size(), "OK")),
                    "skipped step " + i);
        }
    }

    @Test
    void previouslyAcceptedAndWithheldFramesAreBothChecked() throws Exception {
        List<String> inputs = new ArrayList<>(ROTATION);
        inputs.add(8, "PROC_CAPTURED");
        assertEquals("BAD", monitor().run(inputs, Collections.nCopies(inputs.size(), "OK")));
    }

    @Test
    void replacingCaptureOrRestoringOldMaterialInvalidatesTheExperiment() throws Exception {
        for (String extra : List.of("CAPTURE_FRAME", "OTAR(KEY_A)", "CREATE_SA(SPI_1)",
                "REKEY_SA(SPI_1, KEY_RING_MAX)")) {
            List<String> inputs = new ArrayList<>(ROTATION);
            inputs.add(inputs.size() - 1, extra);
            assertNotEquals("BAD", monitor().run(inputs, Collections.nCopies(inputs.size(), "OK")), extra);
        }
    }

    @Test
    void identicalMaterialAndLostCaptureDoNotEstablishThePremise() throws Exception {
        List<String> inputs = new ArrayList<>(ROTATION);
        inputs.set(11, "OTAR(KEY_A)");
        assertNotEquals("BAD", monitor().run(inputs, Collections.nCopies(inputs.size(), "OK")));
        List<String> outputs = new ArrayList<>(Collections.nCopies(ROTATION.size(), "OK"));
        outputs.set(7, "NO_FRAME");
        assertNotEquals("BAD", monitor().run(ROTATION, outputs));
    }

    @Test
    void benignPingDoesNotBreakTheSequence() throws Exception {
        List<String> inputs = new ArrayList<>();
        for (String input : ROTATION) {
            inputs.add("PING");
            inputs.add(input);
        }
        assertEquals("BAD", monitor().run(inputs, Collections.nCopies(inputs.size(), "OK")));
    }

    @Test
    void alternativeUploadUpdatesExistingKeyLifecycleTrackers() throws Exception {
        PropertySpec spec = PropertyCatalogueTest.monitor("KEY-G8.r");
        MonitorDfa key = MonitorDfa.compile(spec, "Active", Set.of(), spec.inputs(), Set.of("OK", "ERROR"));
        assertEquals("Active", key.run(List.of("OTAR_ALT(KEY_A)", "ACTIVATE_KEY(KEY_A)"), List.of("OK", "OK")));
        assertEquals("BAD", key.run(List.of("OTAR_ALT(KEY_A)", "ACTIVATE_KEY(KEY_A)", "ACTIVATE_KEY(KEY_A)"),
                List.of("OK", "OK", "OK")));
    }
}
