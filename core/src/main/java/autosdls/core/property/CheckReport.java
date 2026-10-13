package autosdls.core.property;

import java.io.PrintStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Verdict per monitor plus the findings behind every {@code VIOLATED}, in checking order. */
public final class CheckReport {

    private final Map<String, Verdict> verdicts = new LinkedHashMap<>();
    private final Map<String, List<Finding>> findings = new LinkedHashMap<>();

    public void put(String monitor, Verdict v, List<Finding> f) {
        verdicts.put(monitor, v);
        findings.put(monitor, List.copyOf(f));
    }

    public Map<String, Verdict> verdicts() { return verdicts; }
    public Map<String, List<Finding>> findings() { return findings; }

    public Verdict verdict(String monitor) { return verdicts.get(monitor); }

    /**
     * Folds independently obtained evidence (per-hypothesis oracles, runtime monitor, readout
     * clauses) into the model's findings. Consistent records of the same witness keep the strongest
     * evidence; differing replays retain their outputs and observations as separate records.
     */
    public void mergeEvidence(List<Finding> observed) {
        for (Finding f : observed) {
            List<Finding> merged = new ArrayList<>(findings.getOrDefault(f.monitor(), List.of()));
            boolean present = false;
            for (int i = 0; i < merged.size(); i++) {
                Finding old = merged.get(i);
                if (sameWitness(old, f) && canCombine(old, f)) {
                    if (f.evidence().ordinal() > old.evidence().ordinal()) merged.set(i, f);
                    present = true;
                    break;
                }
            }
            if (!present) merged.add(f);
            put(f.monitor(), supportsViolation(merged) ? Verdict.VIOLATED : Verdict.INCONCLUSIVE, merged);
        }
    }

    private static boolean sameWitness(Finding a, Finding b) {
        return a.edge().equals(b.edge()) && a.inputs().equals(b.inputs()) && a.outputs().equals(b.outputs());
    }

    private static boolean canCombine(Finding a, Finding b) {
        if (a.reproduction() == Finding.Reproduction.DIFFERED || b.reproduction() == Finding.Reproduction.DIFFERED) {
            return a.equals(b);
        }
        return a.observations().equals(b.observations()) && a.impact() == b.impact();
    }

    private static boolean supportsViolation(List<Finding> findings) {
        return findings.stream().anyMatch(f -> f.supportsViolation() && findings.stream().noneMatch(other ->
                other.reproduction() == Finding.Reproduction.DIFFERED && sameWitness(f, other)));
    }

    /** Qualifies model-only results for the implementation; the static checker keeps model verdicts. */
    public void qualifyForRun(boolean finalConformanceCompleted) {
        verdicts.replaceAll((m, v) -> {
            if (v == Verdict.NOT_APPLICABLE) return v;
            List<Finding> fs = findings.getOrDefault(m, List.of());
            if (supportsViolation(fs)) return Verdict.VIOLATED;
            if (v == Verdict.VIOLATED || !finalConformanceCompleted) return Verdict.INCONCLUSIVE;
            return v;
        });
    }

    public void markInconclusive(Set<String> monitors) {
        for (String monitor : monitors) {
            if (verdict(monitor) == Verdict.HOLDS) verdicts.put(monitor, Verdict.INCONCLUSIVE);
        }
    }

    public List<Finding> allFindings() {
        List<Finding> out = new ArrayList<>();
        findings.values().forEach(out::addAll);
        return out;
    }

    public Set<String> violated() {
        Set<String> out = new TreeSet<>();
        verdicts.forEach((k, v) -> { if (v == Verdict.VIOLATED) out.add(k); });
        return out;
    }

    public long count(Verdict v) {
        return verdicts.values().stream().filter(x -> x == v).count();
    }

    /** Verdict → monitor names, as a compact map for {@code _info.json}. */
    public Map<String, List<String>> summary() {
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Verdict v : Verdict.values()) {
            List<String> names = new ArrayList<>();
            verdicts.forEach((k, x) -> { if (x == v) names.add(k); });
            out.put(v.name(), names);
        }
        return out;
    }

    /** The layout of {@code scripts/check-properties.py}, so the two outputs can be diffed. */
    public void print(PrintStream out) {
        for (Verdict v : Verdict.values()) {
            for (Map.Entry<String, Verdict> e : verdicts.entrySet()) {
                if (e.getValue() != v) {
                    continue;
                }
                out.printf("%-15s %s%n", v, e.getKey());
                for (Finding f : findings.getOrDefault(e.getKey(), List.of())) {
                    String tag = f.tag().isEmpty() ? "" : "   [" + f.tag() + "]";
                    boolean modelOnly = f.evidence() == Finding.Evidence.UNKNOWN || f.evidence() == Finding.Evidence.MODEL_CANDIDATE;
                    String conf = modelOnly ? "" : "   (" + f.evidence() + ", reproduction=" + f.reproduction() + ", impact=" + f.impact() + ")";
                    out.printf("      witness %s%s%s%n", f.edge(), tag, conf);
                    out.printf("        trace: %s%n", f.trace());
                }
            }
        }
        if (count(Verdict.INCONCLUSIVE) == 0) {
            out.printf("%n%d violated, %d hold, %d not applicable%n",
                    count(Verdict.VIOLATED), count(Verdict.HOLDS), count(Verdict.NOT_APPLICABLE));
        } else {
            out.printf("%n%d violated, %d hold on checked subject, %d inconclusive, %d not applicable%n",
                    count(Verdict.VIOLATED), count(Verdict.HOLDS), count(Verdict.INCONCLUSIVE), count(Verdict.NOT_APPLICABLE));
        }
    }
}
