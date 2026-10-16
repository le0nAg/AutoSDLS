package autosdls.core.report;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Queue;

import net.automatalib.automaton.transducer.MealyMachine;

/**
 * Writes a learned Mealy machine as a labelled transition system in Aldebaran {@code .aut}
 * format (the CADP / LTSmin exchange format): one {@code input/output} action per Mealy edge —
 * the standard Mealy-to-LTS encoding — and states numbered breadth-first from the initial
 * state, so the file is a deterministic function of the model. Header line
 * {@code des (0, <transitions>, <states>)}.
 */
public final class AutWriter {

    private AutWriter() {}

    public static <S, T> void write(MealyMachine<S, String, T, String> model, Iterable<String> inputs, Path out)
            throws IOException {
        Files.createDirectories(out.getParent() == null ? Path.of(".") : out.getParent());
        Files.writeString(out, render(model, inputs));
    }

    public static <S, T> String render(MealyMachine<S, String, T, String> model, Iterable<String> inputs) {
        Map<S, Integer> ids = new LinkedHashMap<>();
        Queue<S> queue = new ArrayDeque<>();
        List<String> inputList = new ArrayList<>();
        inputs.forEach(inputList::add);
        ids.put(model.getInitialState(), ids.size());
        queue.add(model.getInitialState());
        while (!queue.isEmpty()) {
            S s = queue.poll();
            for (String i : inputList) {
                T t = model.getTransition(s, i);
                if (t == null) {
                    continue;
                }
                S succ = model.getSuccessor(t);
                if (!ids.containsKey(succ)) {
                    ids.put(succ, ids.size());
                    queue.add(succ);
                }
            }
        }
        StringBuilder sb = new StringBuilder();
        List<String> edges = new ArrayList<>();
        for (Map.Entry<S, Integer> e : ids.entrySet()) { // BFS order, alphabet order within a state
            for (String i : inputList) {
                T t = model.getTransition(e.getKey(), i);
                if (t == null) {
                    continue;
                }
                edges.add("(" + e.getValue() + ", \"" + escape(i + "/" + model.getTransitionOutput(t)) + "\", "
                        + ids.get(model.getSuccessor(t)) + ")");
            }
        }
        sb.append("des (0, ").append(edges.size()).append(", ").append(ids.size()).append(")\n");
        for (String edge : edges) {
            sb.append(edge).append('\n');
        }
        return sb.toString();
    }

    private static String escape(String label) {
        return label.replace("\\", "\\\\").replace("\"", "\\\"");
    }
}
