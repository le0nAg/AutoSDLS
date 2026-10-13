package autosdls.core.validate;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import autosdls.core.report.RunIdentity;
import net.automatalib.automaton.transducer.impl.CompactMealy;

class ValidationScopeTest {

    @TempDir
    Path tmp;

    private ValidationScope scope() throws IOException {
        CompactMealy<String, String> m = Models.mealy(List.of("a", "p"), 2, Models.t(0, "a", 1, "OK"), Models.t(1, "p", 1, "ERR"));
        return Models.frozen(tmp, "m", m, Map.of("identity", Map.of("image_id", "sha256:aaa", "command", List.of("x"))));
    }

    @Test
    void compatibleAdapterHasNoIncompatibility() throws IOException {
        assertEquals(List.of(), scope().incompatibilities("sim", Map.of(0, "OK", 1, "ERR"), "ERROR", Set.of("a", "p")));
    }

    @Test
    void differentAdapterMappingOutputsOrCapsAreRejected() throws IOException {
        ValidationScope s = scope();
        assertEquals(1, s.incompatibilities("other", Map.of(0, "OK", 1, "ERR"), "ERROR", Set.of("a", "p")).size());
        assertEquals(1, s.incompatibilities("sim", Map.of(0, "OK", 2, "ERR"), "ERROR", Set.of("a", "p")).size());
        List<String> foreign = s.incompatibilities("sim", Map.of(0, "OK", 1, "ERR"), "ERROR", Set.of("a"));
        assertEquals(1, foreign.size());
        assertTrue(foreign.getFirst().contains("[p]"), foreign.getFirst());
        // ERR is no longer producible once the mapping drops it: both the mapping and the outputs are reported
        assertEquals(2, s.incompatibilities("sim", Map.of(0, "OK"), "ERROR", Set.of("a", "p")).size());
    }

    @Test
    void identityDifferencesIgnoreUnknownFields() throws IOException {
        ValidationScope s = scope();
        assertEquals(List.of(), s.identityDifferences(Map.of("image_id", RunIdentity.UNKNOWN, "command", List.of("x"))));
        assertEquals(1, s.identityDifferences(Map.of("image_id", "sha256:bbb", "command", List.of("x"))).size());
    }

    @Test
    void recordedInputsMustMatchTheModel() throws IOException {
        CompactMealy<String, String> m = Models.mealy(List.of("a", "p"), 1);
        ValidationScope s = Models.frozen(tmp, "m", m, Map.of("inputs", List.of("a")));
        assertFalse(s.hasContext());
    }

    @Test
    void dockerImageIsTakenAfterTheRunOptions() {
        assertEquals("autosdls-adapter-cryptolib", RunIdentity.dockerImage(List.of("docker", "run", "-i", "--rm", "-e",
                "AUTOSDLS_EP_DIALECT", "--name=x", "autosdls-adapter-cryptolib", "--flag")));
        assertEquals(null, RunIdentity.dockerImage(List.of("./harness/fake-harness.sh")));
    }
}
