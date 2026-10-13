package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class ConformanceKitTest {

    @Test
    void referenceHarnessIsCompliant() throws Exception {
        List<ConformanceKit.Check> checks = ConformanceKit.run(TemplateHarness.descriptor(),
                List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)"));
        assertTrue(ConformanceKit.allPassed(checks), checks.toString());
    }
}
