package autosdls.adapter;

import java.util.ArrayList;
import java.util.List;

/**
 * Per-step {@code (abstractIn, concreteIn, concreteOut, abstractOut)} record. Not optional:
 * without it a non-determinism report says only that something broke, not which field to split
 * on when refining the alphabet (CEGAR / AAAR).
 */
public final class TraceLog {

    public record Entry(long query, String abstractIn, String concreteIn, String concreteOut, String abstractOut) {
        @Override
        public String toString() {
            return "#" + query + " " + abstractIn + " -> " + concreteIn + " => " + concreteOut + " -> " + abstractOut;
        }
    }

    private final List<Entry> entries = new ArrayList<>();
    private long query;

    void newQuery() {
        query++;
    }

    void record(String ai, String ci, String co, String ao) {
        entries.add(new Entry(query, ai, ci, co, ao));
    }

    public long queries() {
        return query;
    }

    public List<Entry> entries() {
        return List.copyOf(entries);
    }

    public void clear() {
        entries.clear();
    }
}
