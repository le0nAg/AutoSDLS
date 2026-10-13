package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;

import org.junit.jupiter.api.Test;

class AdapterSULTest {

    @Test
    void mapsStatusesAndSinksAfterRefusal() throws Exception {
        AdapterDescriptor d = TemplateHarness.descriptor();
        try (LineProtocolAdapter a = d.open()) {
            AdapterSUL sul = new AdapterSUL(a, d);
            sul.pre();
            assertEquals("OK", sul.step("REKEY_SA(SPI_1, KEY_A)"));
            assertEquals("SA_INVALID_STATE", sul.step("REKEY_SA(SPI_1, KEY_A)"));
            assertEquals("REFUSED", sul.step("STOP_SA(SPI_CTRL)"));
            assertEquals("REFUSED", sul.step("START_SA(SPI_1)")); // dead query: sink, adapter not contacted
            sul.post();

            sul.pre(); // next query is alive again
            assertEquals("OK", sul.step("REKEY_SA(SPI_1, KEY_A)"));

            List<TraceLog.Entry> log = sul.traceLog().entries();
            assertEquals(5, log.size());
            assertEquals(1, log.get(0).query());
            assertEquals("REKEY_SA(SPI_1,KEY_A)", log.get(0).concreteIn());
            assertEquals("(dead query)", log.get(3).concreteIn());
            assertEquals(2, log.get(4).query());
        }
    }
}
