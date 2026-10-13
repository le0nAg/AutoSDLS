package autosdls.core.validate;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/** {@code validation_report.md}: the outcome first, then why, then the evidence behind it. */
final class ValidationReport {

    private ValidationReport() {}

    @SuppressWarnings("unchecked")
    static void write(Path file, Map<String, Object> doc, Map<String, Object> manifest) throws IOException {
        StringBuilder md = new StringBuilder();
        Map<String, Object> scope = (Map<String, Object>) doc.get("scope");
        md.append("# AutoSDLS validation report\n\n");
        md.append("**Outcome: `").append(doc.get("outcome")).append("`**\n\n");
        List<String> reasons = (List<String>) doc.get("reasons");
        if (!reasons.isEmpty()) {
            md.append("Reasons:\n\n");
            reasons.forEach(r -> md.append("- ").append(r).append('\n'));
            md.append('\n');
        }
        md.append("> ").append(doc.get("qualification")).append("\n\n");

        md.append("## Scope\n\n");
        md.append("| | |\n|---|---|\n");
        row(md, "model", scope.get("model"));
        row(md, "model sha256", scope.get("model_sha256"));
        row(md, "model states", scope.get("model_states"));
        row(md, "inputs", scope.get("inputs"));
        row(md, "run context", scope.get("context") + " (" + scope.get("context_status") + ")");
        row(md, "adapter", scope.get("adapter"));
        row(md, "seed", manifest.get("seed"));
        Map<String, Object> id = (Map<String, Object>) manifest.get("identity");
        if (id != null) {
            row(md, "image id", id.get("image_id"));
            if (id.containsKey("image_ref")) row(md, "image ref (mutable)", id.get("image_ref"));
            row(md, "git revision", id.get("git_revision") + (Boolean.TRUE.equals(id.get("git_dirty")) ? " (dirty)" : ""));
            row(md, "policy env", id.get("policy_env"));
        }
        row(md, "identity changes since learning", doc.get("identity_changes"));
        md.append('\n');

        md.append("## Reset preflight: `").append(doc.get("preflight_status")).append("`\n\n");
        Map<String, Object> pf = (Map<String, Object>) doc.get("preflight");
        md.append(pf.get("symbols")).append(" symbols, ").append(pf.get("resets")).append(" resets, ")
                .append(pf.get("restarts")).append(" harness restarts. Baselines are first queries of fresh instances; ")
                .append("a restart never counts as an in-process RESET pass.\n\n");
        List<Map<String, Object>> checks = (List<Map<String, Object>>) pf.get("checks");
        long bad = checks.stream().filter(c -> !"PASS".equals(c.get("verdict"))).count();
        md.append(checks.size()).append(" history × continuation check(s), ").append(bad).append(" not passed.\n\n");
        if (bad > 0) {
            md.append("| history | continuation | verdict | observed | fresh baseline |\n|---|---|---|---|---|\n");
            checks.stream().filter(c -> !"PASS".equals(c.get("verdict"))).limit(20).forEach(c -> md.append("| ")
                    .append(c.get("history")).append(" | ").append(c.get("continuation")).append(" | ").append(c.get("verdict"))
                    .append(" | ").append(c.get("observed")).append(" | ").append(c.get("baseline")).append(" |\n"));
            md.append('\n');
        }
        if (pf.get("readout_checks") instanceof List<?> rc) {
            md.append("Readout checks (OBSERVE): ").append(rc.size()).append(", failed: ")
                    .append(rc.stream().filter(c -> !Boolean.TRUE.equals(((Map<String, Object>) c).get("passed"))).count()).append("\n\n");
        }

        md.append("## Suite families\n\n");
        md.append("Required for acceptance: ").append(doc.get("required_families")).append(". Stop reason: ")
                .append(doc.get("stop_reason") == null ? "none" : doc.get("stop_reason")).append(".\n\n");
        md.append("| family | status | declared suite | probes | symbols | mismatches | incomplete | duplicates | over length | skipped over budget |\n");
        md.append("|---|---|---|---|---|---|---|---|---|---|\n");
        ((Map<String, Map<String, Object>>) doc.get("families")).forEach((f, l) -> md.append("| ").append(f).append(" | `")
                .append(l.get("status")).append("` | ").append(l.get("declared")).append(" | ").append(l.get("probes")).append(" | ")
                .append(l.get("symbols")).append(" | ").append(l.get("mismatches")).append(" | ").append(l.get("incomplete"))
                .append(" | ").append(l.get("duplicates_skipped")).append(" | ").append(l.get("over_max_query_length")).append(" | ")
                .append(l.get("skipped_over_budget")).append(" |\n"));
        md.append('\n');

        Map<String, Object> w = (Map<String, Object>) doc.get("witness");
        if (w != null) {
            md.append("## Disagreement witness\n\n");
            md.append("- inputs: `").append(w.get("inputs")).append("`\n");
            md.append("- SUT observed: `").append(w.get("observed_outputs")).append("`\n");
            md.append("- model predicted: `").append(w.get("expected_outputs")).append("`\n");
            md.append("- initial execution ").append(w.get("initial_execution")).append(", replays ").append(w.get("confirmations"))
                    .append(" (all reproduced)\n\n");
        }
        List<?> unresolved = (List<?>) doc.get("unresolved");
        List<?> prior = (List<?>) doc.get("prior_unresolved");
        if (!unresolved.isEmpty() || !prior.isEmpty()) {
            md.append("## Unresolved evidence\n\n");
            md.append("This session: ").append(unresolved.size()).append(". Learning run: ").append(prior.size())
                    .append(" (an item counts as disposed only with a recorded reason).\n\n");
            unresolved.stream().limit(20).forEach(u -> md.append("- ").append(u).append('\n'));
            prior.stream().limit(20).forEach(u -> md.append("- (learning) ").append(u).append('\n'));
            md.append('\n');
        }
        List<?> raw = (List<?>) doc.get("raw_variation");
        md.append("## Raw responses\n\n");
        if (raw.isEmpty()) {
            md.append("No raw status variation inside an output class was observed (or the SUT exposes no raw responses).\n\n");
        } else {
            md.append("Raw status codes that differ but map to the same abstract output — diagnostic, not a model mismatch:\n\n");
            raw.forEach(r -> md.append("- ").append(r).append('\n'));
            md.append('\n');
        }
        md.append("## Costs\n\n");
        ((Map<String, Object>) doc.get("costs")).forEach((k, v) -> md.append("- ").append(k).append(": ").append(v).append('\n'));
        md.append("\nOverlap with learning traces: ").append(doc.get("overlap_with_learning")).append("\n");
        Files.writeString(file, md.toString(), StandardCharsets.UTF_8);
    }

    private static void row(StringBuilder md, String k, Object v) {
        md.append("| ").append(k).append(" | ").append(v == null ? "unknown" : String.valueOf(v).replace("|", "\\|")).append(" |\n");
    }
}
