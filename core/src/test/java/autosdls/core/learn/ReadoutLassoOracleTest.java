package autosdls.core.learn;

import static org.junit.jupiter.api.Assertions.*;

import java.io.PrintStream;
import java.util.List;
import java.util.Map;

import autosdls.adapter.AdapterDescriptor;
import autosdls.adapter.ReadoutSUL;
import autosdls.core.ltsmin.LtsminClause;
import net.automatalib.alphabet.impl.Alphabets;
import net.automatalib.automaton.transducer.impl.CompactMealy;
import net.automatalib.word.Word;
import org.junit.jupiter.api.Test;

class ReadoutLassoOracleTest {

    private static final String CREATE = "CREATE_SA(SPI_1)";
    private static final LtsminClause CLAUSE = new LtsminClause(Map.of("sa", "Null"), CREATE,
            Map.of("output", "OK", "sa", "Unkeyed"));

    static final class CreateSul implements ReadoutSUL {
        final boolean faulty;
        final boolean missing;
        String state;
        CreateSul(boolean faulty, boolean missing) { this.faulty = faulty; this.missing = missing; }
        @Override public void pre() { state = "Null"; }
        @Override public void post() {}
        @Override public String step(String in) { if (!faulty) state = "Unkeyed"; return "OK"; }
        @Override public Map<String, String> readout() { return missing ? Map.of() : Map.of("state", state); }
    }

    private static CompactMealy<String, String> merged() {
        CompactMealy<String, String> h = new CompactMealy<>(Alphabets.fromList(List.of(CREATE)));
        h.addInitialState();
        h.addTransition(0, CREATE, 0, "OK");
        return h;
    }

    private static ReadoutLassoOracle oracle(CreateSul sul) {
        return new ReadoutLassoOracle(sul, sul,
                Map.of("sa", new AdapterDescriptor.Readout("state", Map.of("Null", "Null", "Unkeyed", "Unkeyed"))),
                List.of(), Map.of(), 2, new PrintStream(PrintStream.nullOutputStream()));
    }

    @Test
    void matchingOutputsDoNotConfirmAFakeViolationFromMergedStateLabels() {
        ReadoutLassoOracle oracle = oracle(new CreateSul(false, false));
        assertNull(oracle.validate(merged(), "create", "formula", CLAUSE, Word.epsilon(), Word.fromSymbols(CREATE)));
        assertTrue(oracle.violations().isEmpty());
        assertFalse(oracle.inconclusive().isEmpty(), "the model's state-predicate conclusion is unsupported");
    }

    @Test
    void aRealEffectViolationRetainsActualBeforeAndAfterReadouts() {
        ReadoutLassoOracle oracle = oracle(new CreateSul(true, false));
        assertNull(oracle.validate(merged(), "create", "formula", CLAUSE, Word.epsilon(), Word.fromSymbols(CREATE)));
        var violation = oracle.violations().get("create");
        assertNotNull(violation);
        assertEquals(List.of(Map.of("state", "Null"), Map.of("state", "Null")), violation.observations());
        assertEquals(Word.fromSymbols(CREATE), violation.inputs());
    }

    @Test
    void anUnestablishedCandidateSurvivesRelabellingTheFinalModel() {
        ReadoutLassoOracle oracle = oracle(new CreateSul(false, false));
        oracle.validate(merged(), "create", "formula", CLAUSE, Word.epsilon(), Word.fromSymbols(CREATE));
        assertTrue(oracle.inconclusive().containsKey("create"));
        oracle.label(merged(), List.of(CREATE)); // LearnRun labels the final model after learning
        assertTrue(oracle.inconclusive().containsKey("create"), "relabelling must not forget an unestablished candidate");
    }

    @Test
    void unavailableReadoutsAreNotAStatePredicateViolation() {
        ReadoutLassoOracle oracle = oracle(new CreateSul(true, true));
        oracle.validate(merged(), "create", "formula", CLAUSE, Word.epsilon(), Word.fromSymbols(CREATE));
        assertTrue(oracle.violations().isEmpty());
        assertTrue(oracle.inconclusive().containsKey("create"));
    }
}
