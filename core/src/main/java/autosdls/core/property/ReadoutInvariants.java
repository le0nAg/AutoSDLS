package autosdls.core.property;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import autosdls.adapter.AdapterDescriptor;

/**
 * The adapter-declared sanity invariants of {@code adapter.yaml invariants:}, evaluated against
 * OBSERVE readouts by the {@link RuntimeMonitor}: once per RESET and once per step. A defect
 * whose causal variable is itself observable stops being witness-dependent — the readout fires
 * at first occurrence, at whatever depth the learning queries happen to reach it.
 * <p>
 * Four typed templates ({@link AdapterDescriptor.Invariant}): {@code bound} ({@code field <=
 * limit} on every readout), {@code conservation} (two fields sum to a constant, the capacity
 * contract of a fixed-size structure), {@code monotone} (a field moves one way within a query;
 * the previous value is per-query, so a RESET that restores is fine), {@code reset_equals} (a
 * field equals the first post-RESET value this process observed — reset soundness). These are
 * the adapter's sanity claims about observable state; spec conformance stays in the property
 * catalogue, and an invariant verdict never enters a catalogue finding.
 * <p>
 * A field absent or non-numeric on a readout leaves its templates un-evaluated — the
 * catalogue's NOT_APPLICABLE convention, applied to observability. Each invariant trips at most
 * once: a broken state predicate is broken from then on, and the first readout that shows it is
 * the evidence.
 */
public final class ReadoutInvariants {

    /** One invariant tripped on one readout: the state that broke it. */
    public record Violation(String id, String template, String message, Map<String, String> readout) {
    }

    private final List<AdapterDescriptor.Invariant> invariants;
    private final Map<String, String> resetBaseline = new HashMap<>();
    private final Map<String, Long> previousStep = new HashMap<>();
    private final Set<String> tripped = new HashSet<>();

    public ReadoutInvariants(List<AdapterDescriptor.Invariant> invariants) {
        this.invariants = List.copyOf(invariants);
    }

    /**
     * The templates that constrain a field within a query ({@code bound}, {@code conservation},
     * {@code monotone}); {@code reset_equals} is reset-scoped and has no per-repetition reading.
     * Cycle arithmetic ({@code autosdls.core.stress.CycleArithmetic}) accelerates exactly these.
     */
    public static List<AdapterDescriptor.Invariant> perQuery(List<AdapterDescriptor.Invariant> invariants) {
        return invariants.stream().filter(i -> !"reset_equals".equals(i.template())).toList();
    }

    boolean isEmpty() {
        return invariants.isEmpty();
    }

    int size() {
        return invariants.size();
    }

    /**
     * Evaluate the readout a RESET leaves: the value templates on it, and {@code reset_equals}
     * against the first post-RESET value this process observed (the baseline — a RESET that
     * answers differently than the first one is the leak).
     */
    public List<Violation> atReset(Map<String, String> readout) {
        List<Violation> v = valueTemplates(readout);
        for (AdapterDescriptor.Invariant inv : invariants) {
            if (tripped.contains(inv.id()) || !"reset_equals".equals(inv.template())) {
                continue;
            }
            String field = inv.fields().get(0);
            String val = readout.get(field);
            if (val == null) {
                continue;
            }
            String base = resetBaseline.putIfAbsent(field, val);
            if (base != null && !base.equals(val)) {
                tripped.add(inv.id());
                v.add(new Violation(inv.id(), inv.template(), inv.message(), readout));
            }
        }
        previousStep.clear(); // monotone compares within a query, never across the RESET
        return v;
    }

    /** Evaluate a step's readout: the value templates, plus {@code monotone} against the step before. */
    public List<Violation> atStep(Map<String, String> readout) {
        List<Violation> v = valueTemplates(readout);
        for (AdapterDescriptor.Invariant inv : invariants) {
            if (tripped.contains(inv.id()) || !"monotone".equals(inv.template())) {
                continue;
            }
            String field = inv.fields().get(0);
            Long val = numeric(readout, field);
            if (val == null) {
                continue;
            }
            Long prev = previousStep.put(field, val);
            if (prev != null && ("down".equals(inv.direction()) ? val > prev : val < prev)) {
                tripped.add(inv.id());
                v.add(new Violation(inv.id(), inv.template(), inv.message(), readout));
            }
        }
        return v;
    }

    private List<Violation> valueTemplates(Map<String, String> readout) {
        List<Violation> v = new ArrayList<>();
        for (AdapterDescriptor.Invariant inv : invariants) {
            if (tripped.contains(inv.id())) {
                continue;
            }
            boolean broken = switch (inv.template()) {
                case "bound" -> {
                    Long val = numeric(readout, inv.fields().get(0));
                    yield val != null && val > inv.limit();
                }
                case "conservation" -> {
                    Long a = numeric(readout, inv.fields().get(0));
                    Long b = numeric(readout, inv.fields().get(1));
                    yield a != null && b != null && a + b != inv.value();
                }
                default -> false;
            };
            if (broken) {
                tripped.add(inv.id());
                v.add(new Violation(inv.id(), inv.template(), inv.message(), readout));
            }
        }
        return v;
    }

    private static Long numeric(Map<String, String> readout, String field) {
        String v = readout.get(field);
        if (v == null) {
            return null;
        }
        try {
            return Long.parseLong(v);
        } catch (NumberFormatException e) {
            return null; // a labelled value (e.g. "+"): not this template's business
        }
    }
}
