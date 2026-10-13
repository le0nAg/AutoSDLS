# ocaml-sdls adapter

SUT: `Sa.decode` + `Sa.incoming` / `Sa.set_arsn` / `Sa.set_arsnw` over an in-memory `Sa.t`
(ocaml-sdls `lib/sa.mli`, "SA Management Functions (SDLS-EP)"). The harness is OCaml because
the library is; the process boundary makes that free.

- ocaml-sdls has no Recipient-side EP dispatcher yet (`lib/ep.mli` says so). The routing from
  a decoded PDU to the SA it names — and the managed lengths `Sa.decode` needs — are harness
  glue, marked `GLUE` in `harness/sdls_harness.ml`. Keep them minimal; a deviation there is ours.
- Status codes are assigned by the harness (the library returns variants); see `adapter.yaml`.
- Rekey binds key ids without consulting the keystore, so only `KEY_A` is offered: `KEY_B` /
  `KEY_UNKNOWN` would learn the harness, not the library.
- The library is under heavy development: the Dockerfile builds against the checkout named in
  `docker-build.args` (default: `../other-repositories/sdls/ocaml-sdls`). Rebuild the image
  after pulling. Its state names are `Disabled | Unkeyed | Keyed | Operational`
  (`int_of_state` 0..3), `Disabled` being CCSDS's Null.
- Baseline after `RESET`: SPI_1 present and Unkeyed on GVCID (3, 4) — the same as the
  CryptoLib adapter, so the models compare.

## Status (2026-09-15): written, NOT yet built — blocked upstream

`make build-adapter name=ocaml-sdls` stops at `opam install sdls` with `Missing dependency:
theo`. Chain: ocaml-sdls → `fsm` (overlay, `fsm.dev` from `tangled.org/gazagnaire.org/ocaml-fsm`)
→ `theo`, a BDD/theory library `fsm` has used since 2026-07-29 (`lib/guard.ml`), published in
none of: the `samoht` overlay, opam-repository, GitHub, tangled. Pinning `fsm` to a pre-`theo`
commit does not help: ocaml-sdls `lib/sa.ml` uses `Fsm.step_checked`, `Fsm.Undeclared`,
`Fsm.Classifier`, `Fsm.Guard`, which only exist after that commit. `wire >= 1.3.0` had the
same problem and is solved in the Dockerfile by pinning the 1.3.0 tag from GitHub.

To unblock: obtain `theo`'s source (ask the author — Thomas Gazagnaire) and build with
`docker build ... --build-arg THEO_SRC=git+https://.../theo#main` (add it to
`docker-build.args`). The harness (`harness/sdls_harness.ml`) has been written against the
`lib/*.mli` at commit `3e5b0f1` but has not been type-checked, since the library cannot be
built here; expect small fixes on first build.
