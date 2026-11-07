package autosdls.core.alphabet;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import autosdls.core.Repo;
import org.junit.jupiter.api.Test;

class AlphabetLoaderTest {

    @Test
    void yamlAlphabet() throws Exception {
        LearnAlphabet a = AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.yaml"));
        assertEquals(42 + 51 + 11 + 6 + 3 + 2 + 3, a.inputs().size()); // Includes D6 capture/rotation, D8 key probes and D9 AEAD probes.
        assertTrue(a.outputs().contains("OK"));
        assertTrue(a.outputs().contains("BAD_KEY"));
        assertTrue(a.outputs().contains("NO_RESPONSE"), "core-emitted outputs are implicit");
        assertTrue(a.outputs().contains("REFUSED"));
        assertEquals(List.of("Null (No SA)", "Unkeyed", "Keyed", "Operational"), a.states());

        LearnAlphabet core = a.select(List.of("core"));
        assertEquals(List.of("REKEY_SA(SPI_1, KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)"), core.inputs());
        assertEquals(6, a.select(List.of("core", "extended")).inputs().size());
        assertThrows(IllegalArgumentException.class, () -> a.select(List.of("nope")));
        assertTrue(a.provenance().isEmpty());
        assertEquals(8, a.select(List.of("A0")).inputs().size());
        assertEquals(8 + 9 + 2, a.select(List.of("A0", "D0", "D1")).inputs().size());
        assertTrue(a.select(List.of("D0")).inputs().contains("PROC_SN_OUT_OF_WINDOW"), "DP-3 is decided with A0,D0");
        // `full` is exactly the union of the letter batches, in batch order
        assertEquals(a.select(List.of("A0", "A1", "A2", "A3", "B", "C")).inputs(), a.select(List.of("full")).inputs());
        assertEquals(42, a.select(List.of("full")).inputs().size());
        assertEquals(a.select(List.of("B0", "B1")).inputs(), a.select(List.of("B")).inputs());
        // boundary batches: outside `full`, every symbol a value-edge instance of an existing operation
        assertEquals(32, a.select(List.of("A4")).inputs().size());
        assertEquals(4, a.select(List.of("A5")).inputs().size());
        assertEquals(15, a.select(List.of("B2")).inputs().size());
        assertTrue(a.select(List.of("A4")).inputs().contains("SET_ARSN(SPI_OOB)"));
        assertTrue(a.select(List.of("B2")).inputs().contains("REKEY_SA(SPI_1, KEY_RING_OOB)"));
    }

    @Test
    void jsonAlphabetKeepsProvenanceAndBatches() throws Exception {
        LearnAlphabet a = AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.json"));
        assertEquals(8 + 44 + 6 + 3, a.inputs().size());
        assertEquals(8, a.select(List.of("A0")).inputs().size());
        assertEquals(a.select(List.of("0")).inputs(), a.select(List.of("A0")).inputs());
        assertTrue(a.batches().containsKey("D"));
        assertEquals(8, a.select(List.of("B")).inputs().size()); // B0 + B1
        assertEquals("both", a.provenance().get("CREATE_SA(SPI_1)").get("confidence"));
        assertTrue(a.outputs().contains("ALARM_SET"));
        assertTrue(a.outputs().contains("BAD_KEY"));
    }

    @Test
    void frameExplorationBatchesMatchAcrossFormats() throws Exception {
        LearnAlphabet yaml = AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.yaml"));
        LearnAlphabet json = AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.json"));
        assertEquals(List.of("PROC_SAVED", "PROC_SN_WINDOW_EDGE", "PROC_SN_ZERO", "PROC_SN_MAX", "PROC_SN_PREVIOUS"),
                yaml.select(List.of("D2")).inputs());
        assertEquals(List.of("APPLY_TX_VALID"), yaml.select(List.of("D3")).inputs());
        assertEquals(yaml.select(List.of("D2", "D3")).inputs(), json.select(List.of("D2", "D3")).inputs());
        assertEquals(yaml.select(List.of("D6")).inputs(), json.select(List.of("D6")).inputs());
        assertEquals(yaml.select(List.of("Q03")).inputs(), json.select(List.of("Q03")).inputs());
        assertTrue(yaml.select(List.of("Q03")).inputs().containsAll(
                List.of("CAPTURE_FRAME", "PROC_CAPTURED", "OTAR_ALT(KEY_A)", "PING")));
        assertTrue(yaml.outputs().contains("NO_FRAME"));
        assertTrue(json.outputs().contains("NO_FRAME"));
    }

    @Test
    void wireRestriction() throws Exception {
        LearnAlphabet a = AlphabetLoader.load(Repo.root().resolve("catalogue/alphabet.yaml"));
        LearnAlphabet r = a.restrictToCapabilities(java.util.Set.of("REKEY_SA(SPI_1,KEY_A)", "PING", "NOT_A_SYMBOL"));
        assertEquals(List.of("REKEY_SA(SPI_1, KEY_A)", "PING"), r.inputs(), "alphabet order, wire form matched, unknown CAPS ignored");
    }
}
