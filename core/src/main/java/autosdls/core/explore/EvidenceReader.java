package autosdls.core.explore;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;

/**
 * Reads a JSONL evidence file back. Only the last line may be malformed — the record an
 * interrupted run was writing — and it is dropped; a malformed line anywhere else is corruption
 * and fails the read.
 */
public final class EvidenceReader {

    private static final ObjectMapper JSON = new ObjectMapper();

    private EvidenceReader() {}

    public record Records(List<Map<String, Object>> records, boolean truncatedTail) {}

    public static Records read(Path file) throws IOException {
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        List<Map<String, Object>> out = new ArrayList<>();
        boolean truncated = false;
        for (int i = 0; i < lines.size(); i++) {
            String line = lines.get(i);
            if (line.isBlank()) continue;
            try {
                out.add(JSON.readValue(line, new TypeReference<Map<String, Object>>() {}));
            } catch (JsonProcessingException e) {
                if (i != lines.size() - 1) {
                    throw new IOException(file + ":" + (i + 1) + ": malformed evidence record", e);
                }
                truncated = true;
            }
        }
        return new Records(out, truncated);
    }
}
