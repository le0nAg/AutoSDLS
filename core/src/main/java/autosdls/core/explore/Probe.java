package autosdls.core.explore;

import net.automatalib.word.Word;

/** One candidate test: reset, then {@code inputs}, compared step by step with the hypothesis. */
public record Probe(Word<String> inputs, ProbeOrigin origin) {}
