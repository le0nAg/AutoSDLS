package autosdls.core.validate;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;

import autosdls.core.explore.ExplorationOracle.Status;

/**
 * The acceptance decision for one validation session (notes/improvements.md item 5). A pure
 * function of the session's facts, so the policy is testable as a table:
 * <ul>
 *   <li>{@code DISAGREEMENT}: a mismatch was reproduced by every fresh replay. It wins the headline
 *       even when the preflight or completion also failed; those stay separate fields.</li>
 *   <li>{@code AGREES_WITHIN_SCOPE}: context present and compatible, preflight {@code PASSED},
 *       every required family ran its declared finite suite to the end, no unresolved evidence
 *       (this session's, or undisposed evidence of the learning run), model file unchanged.
 *       Finite evidence within the declared suite and bounds — not equivalence, and not a
 *       security verdict.</li>
 *   <li>{@code INCONCLUSIVE}: anything else, with every reason listed.</li>
 *   <li>{@code NOT_RUN}: no validation was performed; learning or conformance completion never
 *       stands in for it.</li>
 * </ul>
 * There is no agreement-percentage threshold: one reproduced mismatch is never outvoted.
 */
public enum ValidationOutcome {
    AGREES_WITHIN_SCOPE, DISAGREEMENT, INCONCLUSIVE, NOT_RUN;

    public record Decision(ValidationOutcome outcome, List<String> reasons) {}

    /**
     * @param contextProblems    missing or insufficient run context (empty: OK)
     * @param identityChanges    SUT-build fields that differ from the learning run
     * @param preflight          the reset preflight status
     * @param families           every family's final status
     * @param required           the families that must be {@code FINITE_SUITE_EXHAUSTED}
     * @param witness            a reproduced disagreement was found
     * @param unresolved         this session's unresolved evidence (inconsistent/unfinished confirmations, incomplete probes)
     * @param priorUndisposed    the learning run's unresolved evidence without a recorded disposition
     * @param rawVariationBlocks raw-variation diagnostics present and policy {@code inconclusive}
     * @param modelUnchanged     the model file's hash is the same after the session
     */
    public static Decision decide(List<String> contextProblems, List<String> identityChanges, ResetPreflight.Status preflight,
                                  Map<String, Status> families, Collection<String> required, boolean witness,
                                  int unresolved, int priorUndisposed, boolean rawVariationBlocks, boolean modelUnchanged) {
        List<String> reasons = new ArrayList<>();
        if (!modelUnchanged) reasons.add("the model file changed during validation");
        contextProblems.forEach(p -> reasons.add("context: " + p));
        identityChanges.forEach(p -> reasons.add("SUT identity differs from the learning run: " + p));
        if (preflight != ResetPreflight.Status.PASSED) reasons.add("reset preflight " + preflight);
        for (String f : required) {
            Status s = families.get(f);
            if (s != Status.FINITE_SUITE_EXHAUSTED) {
                reasons.add("required family '" + f + "' " + (s == null ? "did not run" : "ended " + s));
            }
        }
        if (unresolved > 0) reasons.add(unresolved + " unresolved observation(s) in this session");
        if (priorUndisposed > 0) reasons.add(priorUndisposed + " unresolved learning-run observation(s) without a disposition");
        if (rawVariationBlocks) reasons.add("raw status variation inside an output class (policy: inconclusive)");
        if (witness) return new Decision(DISAGREEMENT, reasons);
        return new Decision(reasons.isEmpty() ? AGREES_WITHIN_SCOPE : INCONCLUSIVE, reasons);
    }
}
