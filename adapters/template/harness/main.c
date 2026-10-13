/*
 * AutoSDLS adapter harness skeleton — implements adapter-api/PROTOCOL.md v1.
 *
 * Fill in the three TODO(...) functions. Everything else (line loop, framing, flushing)
 * is protocol plumbing you should not need to touch. Delete fake-harness.sh once this
 * builds and adapter.yaml points at the binary (or the docker image running it).
 *
 * Contract reminders (PROTOCOL.md §4):
 *   - RESET must be total, or answer FAIL.
 *   - STEP must be deterministic.
 *   - OBSERVE must not change SUT state.
 *   - flush stdout after every response (done in respond()).
 *
 * RESET policy (env AUTOSDLS_RESET, optional convention — PROTOCOL.md §4.1):
 *   reinit (default) — full re-seed: tear the SUT down and bring it up from its fixed seed image.
 *                      The total reset; the only one that is sound for every alphabet.
 *   sequence         — protocol-level navigation, no re-seed: return to the baseline with ordinary
 *                      protocol commands, so resource use (table slots, key-ring entries, buffers)
 *                      accumulates across queries. Opt-in robustness mode
 *                      (notes/detecting-resource-leaks.md); document which batches it is sound for.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ADAPTER_NAME "template"
#define PROTOCOL_VERSION "1"

/* Abstract input symbols this adapter executes, in wire form (no whitespace). */
static const char *CAPS[] = {
    "REKEY_SA(SPI_1,KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)", "EXPIRE_SA(SPI_1)",
};

static void respond(const char *line)
{
    fputs(line, stdout);
    fputc('\n', stdout);
    fflush(stdout); /* a buffered harness looks identical to a hung SUT */
}

static int reset_reinit = 1; /* AUTOSDLS_RESET=reinit (default) */

/* Return the SUT to its fixed initial configuration. 0 on success, -1 to answer FAIL. */
static int sut_reset(void)
{
    if (reset_reinit)
    {
        /* TODO(reset-reinit): re-initialise the SUT from its seed image (e.g. shutdown + init),
         * restoring every store, counter, log and alarm flag. */
        return 0;
    }
    /* TODO(reset-sequence): drive the SUT back to the baseline with protocol commands only, e.g.
     * STOP_SA / EXPIRE_SA / DELETE_SA / CREATE_SA on SPI_1 (each a no-op when its guard fails),
     * then verify the baseline readout and return -1 if it was not reached. Never re-seed here:
     * the point of this mode is that implementation state persists across queries. */
    return 0;
}

/*
 * TODO(step): execute one abstract symbol (wire form, e.g. "REKEY_SA(SPI_1,KEY_A)").
 * Return 1 and set *code (+ optional *token) for STATUS, or return 0 to answer REFUSED with
 * *token as the reason. See adapter-api/codec-c/ for a reference SDLS-EP PDU encoder.
 */
static int sut_step(const char *symbol, int *code, const char **token)
{
    (void)symbol;
    *code  = -1;
    *token = "NOT_IMPLEMENTED";
    return 1;
}

/* TODO(observe): write a non-perturbing "FSR k=v ..." readout into buf, or return 0 for UNSUPPORTED. */
static int sut_observe(char *buf, size_t len)
{
    (void)buf;
    (void)len;
    return 0;
}

int main(void)
{
    char line[1024];
    char out[1024];

    const char *policy = getenv("AUTOSDLS_RESET");
    reset_reinit = policy == NULL || strcmp(policy, "sequence") != 0;
    fprintf(stderr, "[" ADAPTER_NAME " harness] reset=%s\n", reset_reinit ? "reinit" : "sequence");

    while (fgets(line, sizeof line, stdin) != NULL)
    {
        line[strcspn(line, "\r\n")] = '\0';
        char *cmd = strtok(line, " ");
        char *arg = strtok(NULL, " ");
        if (cmd == NULL)
        {
            respond("ERROR empty request");
        }
        else if (strcmp(cmd, "HELLO") == 0)
        {
            respond("AUTOSDLS " PROTOCOL_VERSION " " ADAPTER_NAME);
        }
        else if (strcmp(cmd, "CAPS") == 0)
        {
            size_t n = 0;
            n += (size_t)snprintf(out + n, sizeof out - n, "CAPS");
            for (size_t i = 0; i < sizeof CAPS / sizeof CAPS[0]; i++)
                n += (size_t)snprintf(out + n, sizeof out - n, " %s", CAPS[i]);
            respond(out);
        }
        else if (strcmp(cmd, "RESET") == 0)
        {
            respond(sut_reset() == 0 ? "OK" : "FAIL reset did not complete");
        }
        else if (strcmp(cmd, "STEP") == 0)
        {
            if (arg == NULL)
            {
                respond("ERROR STEP needs a symbol");
                continue;
            }
            int code = 0;
            const char *token = NULL;
            if (sut_step(arg, &code, &token))
                snprintf(out, sizeof out, "STATUS %d%s%s", code, token ? " " : "", token ? token : "");
            else
                snprintf(out, sizeof out, "REFUSED %s", token ? token : "");
            respond(out);
        }
        else if (strcmp(cmd, "OBSERVE") == 0)
        {
            respond(sut_observe(out, sizeof out) ? out : "UNSUPPORTED");
        }
        else if (strcmp(cmd, "QUIT") == 0)
        {
            respond("BYE");
            return 0;
        }
        else
        {
            respond("ERROR unknown request");
        }
    }
    return 0;
}
