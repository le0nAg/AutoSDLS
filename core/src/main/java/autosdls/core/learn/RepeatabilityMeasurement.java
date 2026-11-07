package autosdls.core.learn;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;

import autosdls.adapter.AdapterException;
import com.fasterxml.jackson.databind.ObjectMapper;
import de.learnlib.sul.SUL;

/** Estimates agreement of two fresh executions under a fixed, model-independent input distribution. */
final class RepeatabilityMeasurement {
    static final int SAMPLE_PAIRS = 1000;
    static final int MAX_LENGTH = 20;
    static final double CONFIDENCE = 0.95;
    private static final ObjectMapper JSON = new ObjectMapper();

    record Result(Map<String, Object> stats) {
        boolean consistent() {
            return "COMPLETE".equals(stats.get("status")) && ((Number) stats.get("conflicting_pairs")).longValue() == 0;
        }
    }

    private RepeatabilityMeasurement() {}

    static Result run(SUL<String, String> sul, List<String> inputs, long seed, Path out, String name) throws IOException {
        if (inputs.isEmpty()) throw new IllegalArgumentException("repeatability estimation needs a nonempty alphabet");
        List<String> alphabet = inputs.stream().distinct().sorted().toList();
        Random random = new Random(seed);
        Files.createDirectories(out);
        Path evidence = out.resolve(name + "_repeatability.jsonl");
        long resets = 0, symbols = 0, complete = 0, conflicts = 0, sinks = 0;
        RuntimeException failure = null;
        long started = System.nanoTime();
        try (BufferedWriter writer = Files.newBufferedWriter(evidence)) {
            for (int pair = 0; pair < SAMPLE_PAIRS; pair++) {
                int length = 1 + random.nextInt(MAX_LENGTH);
                List<String> word = new ArrayList<>();
                for (int i = 0; i < length; i++) word.add(alphabet.get(random.nextInt(alphabet.size())));
                List<List<String>> observations = new ArrayList<>();
                Map<String, Object> record = new LinkedHashMap<>();
                record.put("pair", pair + 1);
                record.put("inputs", word);
                try {
                    for (int execution = 0; execution < 2; execution++) {
                        List<String> observed = new ArrayList<>();
                        observations.add(observed);
                        resets++;
                        sul.pre();
                        try {
                            for (String input : word) {
                                symbols++;
                                observed.add(sul.step(input));
                            }
                        } finally {
                            sul.post();
                        }
                    }
                } catch (RuntimeException e) {
                    failure = e;
                    record.put("error", e.toString());
                }
                record.put("outputs", observations);
                record.put("complete", failure == null);
                if (failure == null) {
                    boolean agrees = observations.get(0).equals(observations.get(1));
                    record.put("agrees", agrees);
                    complete++;
                    if (!agrees) conflicts++;
                    if (observations.stream().flatMap(List::stream)
                            .anyMatch(o -> o.equals("NO_RESPONSE") || o.equals("REFUSED"))) sinks++;
                }
                writer.write(JSON.writeValueAsString(record));
                writer.newLine();
                writer.flush();
                if (failure != null) break;
            }
        }
        Map<String, Object> stats = new LinkedHashMap<>();
        stats.put("status", failure == null ? "COMPLETE" : "INCOMPLETE");
        stats.put("requested_pairs", SAMPLE_PAIRS);
        stats.put("completed_pairs", complete);
        stats.put("conflicting_pairs", conflicts);
        stats.put("pairs_with_sink_outputs", sinks);
        stats.put("pair_agreement", complete == 0 ? null : 1.0 - (double) conflicts / complete);
        stats.put("seed", seed);
        stats.put("inputs", alphabet);
        stats.put("min_length", 1);
        stats.put("max_length", MAX_LENGTH);
        stats.put("sampling", "java.util.Random; uniform length 1..20, uniform symbols from sorted alphabet, with replacement");
        stats.put("scope", "SUT + harness + reset + abstract outputs; fixed sample before learning");
        stats.put("reset_attempts", resets);
        stats.put("symbol_attempts", symbols);
        stats.put("time_s", (System.nanoTime() - started) / 1e9);
        stats.put("evidence_file", evidence.getFileName().toString());
        stats.put("confidence_interval", null);
        if (failure == null) {
            double estimate = (Double) stats.get("pair_agreement");
            double radius = Math.sqrt(Math.log(2 / (1 - CONFIDENCE)) / (2 * complete));
            stats.put("confidence_interval", Map.of("method", "Hoeffding", "level", CONFIDENCE,
                    "lower", Math.max(0, estimate - radius), "upper", Math.min(1, estimate + radius),
                    "assumptions", "independent sample pairs, independent fresh executions given each word, stationary reset distribution"));
        } else {
            stats.put("error", failure.toString());
        }
        JSON.writerWithDefaultPrettyPrinter().writeValue(out.resolve(name + "_repeatability.json").toFile(), stats);
        if (failure != null) throw new AdapterException("repeatability estimation incomplete; see " + evidence, failure);
        System.out.println("Observed repeatability estimate=" + stats.get("pair_agreement")
                + " pairs=" + complete + " conflicts=" + conflicts + " (95% Hoeffding interval: "
                + ((Map<?, ?>) stats.get("confidence_interval")).get("lower") + ".."
                + ((Map<?, ?>) stats.get("confidence_interval")).get("upper") + ")");
        return new Result(stats);
    }
}
