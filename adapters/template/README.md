# Adapter template

Copy with `make add-adapter name=<x>` from the repository root. Then:

1. `adapter.yaml` — set `name`, `command`, and the `outputs:` table for your SUT's status codes.
2. `harness/main.c` — fill `sut_reset`, `sut_step`, `sut_observe`. Any language works as long
   as it speaks `adapter-api/PROTOCOL.md`; the C skeleton is just the shortest path.
3. `Dockerfile` — build your SUT and link the harness; `docker run -i` of the image is the harness.
4. `make adapter-check name=<x>` until every check passes.

`harness/fake-harness.sh` is the protocol's reference implementation (a scripted 3-state SA
lifecycle). Keep it around while wiring the real harness — it is what `adapter-check` and the
core's tests use — and delete it when the C harness is done.

Nothing in `core/` is needed to write an adapter. Nothing of your adapter needs to be shared
back: a private adapter directory is `.gitignore`d by default.
