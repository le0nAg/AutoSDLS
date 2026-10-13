package autosdls.core.explore;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Map;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class EvidenceTest {

    @TempDir
    Path tmp;

    private static ProbeObservation observation(String id, String replayOf) {
        ProbeOrigin origin = new ProbeOrigin("cycles", 3, List.of("a"), List.of("b"), 2, List.of("c"));
        return new ProbeObservation(id, replayOf == null ? "exploration" : "confirmation", replayOf, origin, 3,
                List.of("a", "b", "b", "c"), List.of("a", "b", "b", "c"), List.of("OK", "OK", "OK", "OK"),
                List.of("OK", "OK", "OK", "ERR"), 3, ProbeObservation.Completion.MISMATCHED, null, -1, 4, 1, 0);
    }

    @Test
    void jsonlRoundTripKeepsLinksAndSchema() throws IOException {
        JsonlEvidenceSink sink = new JsonlEvidenceSink(tmp.resolve("exploration"), "m");
        sink.execution(observation("e00001", null));
        sink.execution(observation("e00002", "e00001"));
        sink.counterexample(Map.of("initial_execution", "e00001", "outcome", "REPRODUCED"));
        sink.close();

        EvidenceReader.Records ex = EvidenceReader.read(sink.executionsFile());
        assertFalse(ex.truncatedTail());
        assertEquals(2, ex.records().size());
        Map<String, Object> first = ex.records().getFirst();
        assertEquals(1, first.get("schema_version"));
        assertEquals(3, first.get("first_mismatch"));
        assertEquals("mismatched", first.get("completion"));
        assertEquals(2, ((Map<?, ?>) first.get("origin")).get("checkpoint"));
        assertEquals("e00001", ex.records().get(1).get("replay_of"));
        assertEquals("REPRODUCED", EvidenceReader.read(sink.counterexamplesFile()).records().getFirst().get("outcome"));
    }

    @Test
    void interruptedLastRecordIsDroppedButCorruptionIsNot() throws IOException {
        JsonlEvidenceSink sink = new JsonlEvidenceSink(tmp, "m");
        sink.execution(observation("e00001", null));
        sink.close();
        Files.writeString(sink.executionsFile(), "{\"schema_version\":1,\"execution_id\":\"e0", StandardOpenOption.APPEND);
        EvidenceReader.Records r = EvidenceReader.read(sink.executionsFile());
        assertTrue(r.truncatedTail());
        assertEquals(1, r.records().size());

        Files.writeString(sink.executionsFile(), "\n{\"execution_id\":\"e00003\"}\n", StandardOpenOption.APPEND);
        assertThrows(IOException.class, () -> EvidenceReader.read(sink.executionsFile()));
    }
}
