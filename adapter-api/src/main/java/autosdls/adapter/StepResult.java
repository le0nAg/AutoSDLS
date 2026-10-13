package autosdls.adapter;

/** Raw outcome of one {@code STEP}, before mapping to the abstract output alphabet. */
public sealed interface StepResult {

    /** {@code STATUS <code> [<token>]}: the SUT answered. */
    record Status(int code, String token) implements StepResult {}

    /** {@code REFUSED <reason>}: the adapter declined to execute the symbol. */
    record Refused(String reason) implements StepResult {}

    /** The adapter died, closed stdout, or answered something unparseable. */
    record NoResponse(String reason) implements StepResult {}
}
