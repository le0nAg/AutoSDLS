package autosdls.adapter;

/** A contract violation that must abort the run (failed reset, protocol mismatch, fatal status). */
public class AdapterException extends RuntimeException {
    public AdapterException(String message) {
        super(message);
    }

    public AdapterException(String message, Throwable cause) {
        super(message, cause);
    }
}
