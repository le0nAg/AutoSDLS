package autosdls.core.learn;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.io.Writer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;

import de.learnlib.filter.statistic.sul.CounterSUL;
import de.learnlib.oracle.EquivalenceOracle.MealyEquivalenceOracle;
import de.learnlib.query.DefaultQuery;
import net.automatalib.alphabet.Alphabet;
import net.automatalib.automaton.transducer.MealyMachine;
import net.automatalib.serialization.dot.GraphDOT;
import net.automatalib.word.Word;

/**
 * Head of the equivalence chain: never finds a counterexample, only writes every hypothesis to
 * {@code <out>/hypotheses/<name>_H<n>.dot} plus a {@code hypotheses.json} index as it is proposed.
 * A run that dies mid-learning (a SUT that crashes its adapter beyond a restart) still leaves the
 * hypotheses it reached, and {@link #last()} is the model of record for its partial output.
 */
final class HypothesisRecorder implements MealyEquivalenceOracle<String, String> {

    private final Path dir;
    private final String name;
    private final Alphabet<String> alphabet;
    private final CounterSUL<String, String> counted;
    private final Instant t0;
    private final List<Map<String, Object>> index = new ArrayList<>();
    private MealyMachine<?, String, ?, String> last;

    HypothesisRecorder(Path outDir, String name, Alphabet<String> alphabet, CounterSUL<String, String> counted, Instant t0) {
        this.dir = outDir.resolve("hypotheses");
        this.name = name;
        this.alphabet = alphabet;
        this.counted = counted;
        this.t0 = t0;
    }

    @Override
    public DefaultQuery<String, Word<String>> findCounterExample(MealyMachine<?, String, ?, String> hyp,
                                                                  Collection<? extends String> inputs) {
        last = hyp;
        int n = index.size() + 1;
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("hypothesis", n);
        row.put("states", hyp.size());
        row.put("resets", counted.getResetCounter().getCount());
        row.put("symbols", counted.getSymbolCounter().getCount());
        row.put("t_s", Duration.between(t0, Instant.now()).toMillis() / 1000.0);
        index.add(row);
        try {
            Files.createDirectories(dir);
            // temp file, then rename: an interrupted run never leaves a half-written hypothesis
            Path dot = dir.resolve(name + "_H" + n + ".dot");
            Path tmp = dir.resolve(name + "_H" + n + ".dot.tmp");
            try (Writer w = Files.newBufferedWriter(tmp)) {
                GraphDOT.write(hyp, alphabet, w);
            }
            Files.move(tmp, dot, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
            Path json = dir.resolve("hypotheses.json");
            Path jsonTmp = dir.resolve("hypotheses.json.tmp");
            new ObjectMapper().enable(SerializationFeature.INDENT_OUTPUT).writeValue(jsonTmp.toFile(), index);
            Files.move(jsonTmp, json, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        System.err.println("[autosdls] hypothesis H" + n + ": " + hyp.size() + " states");
        return null;
    }

    /** The latest hypothesis, or {@code null} before the first one. */
    MealyMachine<?, String, ?, String> last() {
        return last;
    }

    int count() {
        return index.size();
    }
}
