package autosdls.adapter;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TraceLogTest {

    @Test
    void inMemoryKeepsEverything() {
        TraceLog log = new TraceLog();
        log.newQuery();
        for (int i = 0; i < TraceLog.TAIL + 5; i++) log.record("A", "a", "STATUS 0", "OK");
        assertEquals(TraceLog.TAIL + 5, log.entries().size());
        assertEquals(null, log.streamTarget());
    }

    @Test
    void streamingWritesEveryEntryAndKeepsATail(@TempDir Path dir) throws Exception {
        TraceLog log = new TraceLog();
        log.newQuery();
        log.record("EARLY", "e", "STATUS 0", "OK");          // recorded before streaming starts
        Path f = dir.resolve("sub/m_trace.log");
        log.streamTo(f);
        for (int q = 0; q < 3; q++) {
            log.newQuery();
            for (int i = 0; i < TraceLog.TAIL; i++) log.record("A" + i, "a", "STATUS 0", "OK");
        }
        List<String> lines = Files.readAllLines(f);         // at least everything up to the last query boundary
        assertTrue(lines.size() >= 1 + 2 * TraceLog.TAIL, "flushed " + lines.size());
        log.close();
        lines = Files.readAllLines(f);
        assertEquals(1 + 3 * TraceLog.TAIL, lines.size());
        assertTrue(lines.get(0).contains("EARLY"));
        assertEquals("#4 A999 -> a => STATUS 0 -> OK", lines.get(lines.size() - 1));
        List<TraceLog.Entry> tail = log.entries();
        assertEquals(TraceLog.TAIL, tail.size());
        assertEquals("A0", tail.get(0).abstractIn());
        assertEquals(f.toAbsolutePath().normalize(), log.streamTarget());
    }
}
