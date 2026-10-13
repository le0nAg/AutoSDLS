package autosdls.core.property;

import java.util.List;
import java.util.Map;

/**
 * A property violation as the reporter publishes it ({@code notes/architecture.md} §4.2:
 * "a finding without a clause reference and a confirmation flag is not a finding").
 *
 * @param monitor        {@code SA-G5.e}
 * @param property       {@code SA-G5}
 * @param classification requirement category: {@code COMP}, {@code SEC}, or {@code BOTH}; not an impact assessment
 * @param clauseRef      the Blue Book clauses the property is anchored to
 * @param edge           the violating spec edge, {@code Keyed --CREATE_SA(SPI_1)/*-> BAD}
 * @param inputs         the witness input word
 * @param outputs        the outputs observed along it (on the model, or on the SUT once confirmed)
 * @param confirmedOnSut legacy observation flag; use evidence and reproduction for new consumers
 * @param tag            the checker's qualification of the witness kind (effect variants), or empty
 * @param evidence       {@code MODEL_CANDIDATE}: found on a model only; {@code OBSERVED}: one actual
 *                       execution showed it; {@code REPRODUCED}: a second, independent execution
 *                       answered the same; {@code UNKNOWN}: legacy artifact without evidence metadata
 * @param impact         {@code DEMONSTRATED} only once an attack outcome has been assessed; never inferred
 *                       from the classification
 * @param reproduction   whether an independent replay was attempted and whether it matched
 * @param replayOutputs  the outputs of that replay (empty when none was attempted)
 * @param observations   the adapter readouts around the witness (reset, then after every input), when taken
 */
public record Finding(String monitor,
                      String property,
                      String classification,
                      List<String> clauseRef,
                      String edge,
                      List<String> inputs,
                      List<String> outputs,
                      boolean confirmedOnSut,
                      String tag,
                      Evidence evidence,
                      Impact impact,
                      Reproduction reproduction,
                      List<String> replayOutputs,
                      List<Map<String, String>> observations) {

    public enum Evidence { UNKNOWN, MODEL_CANDIDATE, OBSERVED, REPRODUCED }
    public enum Impact { NOT_ASSESSED, DEMONSTRATED }
    public enum Reproduction { NOT_ATTEMPTED, MATCHED, DIFFERED }

    public Finding {
        clauseRef = List.copyOf(clauseRef);
        inputs = List.copyOf(inputs);
        outputs = List.copyOf(outputs);
        tag = tag == null ? "" : tag;
        evidence = evidence == null ? Evidence.UNKNOWN : evidence;
        impact = impact == null ? Impact.NOT_ASSESSED : impact;
        reproduction = reproduction == null ? Reproduction.NOT_ATTEMPTED : reproduction;
        replayOutputs = replayOutputs == null ? List.of() : List.copyOf(replayOutputs);
        observations = observations == null ? List.of() : observations.stream().map(Map::copyOf).toList();
    }

    public Finding(String monitor, String property, String classification, List<String> clauseRef, String edge,
                   List<String> inputs, List<String> outputs, boolean confirmedOnSut, String tag) {
        this(monitor, property, classification, clauseRef, edge, inputs, outputs, confirmedOnSut, tag,
                Evidence.UNKNOWN, Impact.NOT_ASSESSED, Reproduction.NOT_ATTEMPTED, List.of(), List.of());
    }

    public static Finding of(PropertySpec spec, ProductSearch.Witness w, boolean confirmed) {
        String tag = "";
        if (spec.isEffectVariant()) {
            tag = w.edge().unlessViolated() != null
                    ? "success specified only in the target; " + w.edge().unlessViolated() + " holds"
                    : "required success failed";
        }
        return new Finding(spec.monitorName(), spec.propertyId(), spec.klass(), spec.specRef(),
                w.edge().describe(), w.inputs().asList(), w.outputs().asList(), confirmed, tag,
                confirmed ? Evidence.REPRODUCED : Evidence.MODEL_CANDIDATE, Impact.NOT_ASSESSED,
                confirmed ? Reproduction.MATCHED : Reproduction.NOT_ATTEMPTED,
                confirmed ? w.outputs().asList() : List.of(), List.of());
    }

    public String trace() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < inputs.size(); i++) {
            if (i > 0) {
                sb.append(" · ");
            }
            sb.append(inputs.get(i)).append('/').append(outputs.get(i));
        }
        return sb.toString();
    }

    public Finding confirmed(List<String> sutOutputs) {
        return new Finding(monitor, property, classification, clauseRef, edge, inputs, outputs, true, tag,
                Evidence.REPRODUCED, impact, Reproduction.MATCHED, sutOutputs, observations);
    }

    public Finding observed() {
        return new Finding(monitor, property, classification, clauseRef, edge, inputs, outputs, true, tag,
                Evidence.OBSERVED, impact, Reproduction.NOT_ATTEMPTED, List.of(), observations);
    }

    public Finding notReproduced(List<String> sutOutputs) {
        Evidence retained = evidence == Evidence.REPRODUCED ? Evidence.OBSERVED : evidence;
        return new Finding(monitor, property, classification, clauseRef, edge, inputs, outputs, false, tag,
                retained, impact, Reproduction.DIFFERED, sutOutputs, observations);
    }

    public boolean supportsViolation() {
        return (evidence == Evidence.OBSERVED || evidence == Evidence.REPRODUCED)
                && reproduction != Reproduction.DIFFERED;
    }
}
