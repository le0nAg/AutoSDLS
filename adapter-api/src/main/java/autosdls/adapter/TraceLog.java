package autosdls.adapter;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;

/**
 * Per-step {@code (abstractIn, concreteIn, concreteOut, abstractOut)} record. Not optional:
 * without it a non-determinism report says only that something broke, not which field to split
 * on when refining the alphabet (CEGAR / AAAR).
 *
 * <p>By default every entry stays in memory until {@link #clear()} (validate and discover drain it
 * per probe). A long learning run instead {@link #streamTo streams} entries to its
 * {@code _trace.log} as they happen and keeps only the last {@link #TAIL} in memory: held whole,
 * the trace grew with every query sent (about 2.7G for one 96-state run) and exhausted the heap.
 */
public final class TraceLog implements AutoCloseable {

    /** Entries kept in memory while streaming: enough context for an adapter failure or a conflict. */
    public static final int TAIL = 1000;

    public record Entry(long query, String abstractIn, String concreteIn, String concreteOut, String abstractOut) {
        @Override
        public String toString() {
            return "#" + query + " " + abstractIn + " -> " + concreteIn + " => " + concreteOut + " -> " + abstractOut;
        }
    }

    private final ArrayDeque<Entry> entries = new ArrayDeque<>();
    private long query;
    private Writer out;
    private Path target;

    void newQuery() {
        query++;
        if (out != null) {
            try {
                out.flush();                       // a run the SUT or the JVM kills keeps its trace
            } catch (IOException x) {
                throw new UncheckedIOException("trace " + target, x);
            }
        }
    }

    void record(String ai, String ci, String co, String ao) {
        Entry e = new Entry(query, ai, ci, co, ao);
        if (out != null) {
            try {
                out.write(e.toString());
                out.write('\n');
            } catch (IOException x) {
                throw new UncheckedIOException("trace " + target, x);
            }
            if (entries.size() == TAIL) {
                entries.removeFirst();
            }
        }
        entries.addLast(e);
    }

    /**
     * From now on write every entry to {@code file} (truncated first) and keep only the last
     * {@link #TAIL} in memory. Entries recorded before the call go to the file too.
     */
    public void streamTo(Path file) throws IOException {
        if (out != null) {
            throw new IllegalStateException("trace already streams to " + target);
        }
        Files.createDirectories(file.toAbsolutePath().getParent());
        out = Files.newBufferedWriter(file);
        target = file.toAbsolutePath().normalize();
        for (Entry e : entries) {
            out.write(e.toString());
            out.write('\n');
        }
        while (entries.size() > TAIL) {
            entries.removeFirst();
        }
    }

    /** The file this trace streams to, or {@code null} when it is held in memory. */
    public Path streamTarget() {
        return target;
    }

    public long queries() {
        return query;
    }

    /** All entries, or only the last {@link #TAIL} while streaming. */
    public List<Entry> entries() {
        return new ArrayList<>(entries);
    }

    public void clear() {
        entries.clear();
    }

    /** Flushes and closes the streamed file; a no-op for an in-memory trace. */
    @Override
    public void close() throws IOException {
        if (out != null) {
            out.close();
            out = null;
        }
    }
}
