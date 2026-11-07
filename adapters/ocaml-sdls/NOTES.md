# ocaml-sdls adapter

SUT: `Sa.decode` + `Sa.incoming` / `Sa.set_arsn` / `Sa.set_arsnw` over an in-memory `Sa.t`
(ocaml-sdls `lib/sa.mli`, "SA Management Functions (SDLS-EP)"); since 2026-10-21 also key
management (`Otar.*` over an in-memory `Otar.t`) and the data plane (`Sdls.protect_frame` /
`unprotect_frame`). The harness is OCaml because
the library is; the process boundary makes that free.

- ocaml-sdls has no Recipient-side EP dispatcher yet (`lib/ep.mli` says so). The routing from
  a decoded PDU to the SA it names (and the managed lengths `Sa.decode` needs) are harness
  glue, marked `GLUE` in `harness/sdls_harness.ml`. Keep them minimal; a deviation there is ours.
- Status codes are assigned by the harness (the library returns variants); see `adapter.yaml`.
- Rekey: `Sa.incoming` binds key ids without consulting a keystore. Since 2026-10-21 the harness
  routes Rekey SA through `Otar.rekey_sa` (the library's SA/key integration: both keys must be
  usable session keys, then `Sa.incoming`), so `KEY_UNKNOWN` and key-state refusals are the library's.
- The library is under heavy development: the Dockerfile builds against the checkout named in
  `docker-build.args` (default: `../other-repositories/sdls/ocaml-sdls`). Rebuild the image
  after pulling. Its state names are `Disabled | Unkeyed | Keyed | Operational`
  (`int_of_state` 0..3), `Disabled` being CCSDS's Null.
- Baseline after `RESET`: SPI_1 present and Unkeyed on GVCID (3, 4), the same as the
  CryptoLib adapter, so the models compare.

## Status (2026-10-16): builds and runs at ocaml-sdls c581889

Image `autosdls-adapter-ocaml-sdls`, conformance kit passes, every CAPS symbol checked by hand to
hit its code path (Unkeyed→Keyed→Operational, refusals typed, OBSERVE moves). First A0 learn:
6 states, CONFORMANCE_COMPLETED.

How the old blocker went away, and what else it took (all in the Dockerfile):
- `theo` (BDDs with theories; fsm's `lib/guard.ml` uses it to decide guard partitions, i.e. on
  the path that builds the SA/key machines) is public at github.com/vouillon/theo (MIT); the
  2026-09-15 search missed it. `THEO_SRC` now defaults to it.
- Base image OCaml 5.3 → 5.4: the overlay's `nox-cbor` needs ocaml >= 5.4.
- Upstream packaging bug in nox-crypto: `keyed`/`cmac` are dune `private_modules` but re-exported
  from `crypto.mli`, so any consumer of the installed package fails ("Crypto.Keyed is an alias for
  module Crypto__Keyed, which is missing"). Workaround: pin nox-crypto with `-k path` to a clone
  without the `private_modules` stanza (visibility only). Worth reporting upstream.
- The 2bb8e22 checkout no longer builds against the overlay's head; pulled to c581889.

Harness changes for c581889 (dialect, see AGENTS rule 1):
- EP `PDU_LEN` is now read in BITS (spec 355.1-B-1 5.3.2.3.2; before: bytes) and a length that is
  not a multiple of 8 is `Invalid_length` (code 18 → MALFORMED). The harness writes bits.
- SPIs/GVCIDs are `Spi.t` / `Gvcid.t`.
- `KEY_B` (id 2) added: the SA now remembers spent encryption key ids and refuses to re-bind one
  (`Rekey_rebinds_a_spent_key`, also across DELETE+CREATE), so with `KEY_A` alone it could be keyed
  only once. The A0 model's SA-HAPPY / SA-G1.e / SA-G2.e violations are exactly that refusal
  (REKEY(KEY_A)·EXPIRE·REKEY(KEY_A) → refused): designed behaviour (GCM counter reuse), a monitor
  premise gap, not a library defect.

## 2026-10-21: key management and data plane

Harness extended so every service the library implements is learnable (AGENTS.md "testable").
New CAPS (shared alphabet names, catalogue/alphabet-d45.yaml):
- B0/B1: `OTAR(KEY_A)`, `ACTIVATE_KEY` / `DEACTIVATE_KEY` / `DESTROY_KEY(KEY_A)`,
  `ACTIVATE_KEY` / `DEACTIVATE_KEY(KEY_UNKNOWN)`, `OTAR_BADMAC(KEY_A)` (last tag bit flipped),
  `OTAR_BADTLV(KEY_A)` (key block one byte short).
- B2: the four key symbols on `KEY_MASTER_MAX` (127, CryptoLib's last master id; this library keeps
  master and session keys in separate tables, so 127 is just another session id). `KEY_RING_MAX` /
  `KEY_RING_OOB` are refused: the receiver has no bounded ring.
- A1: `REKEY_SA(SPI_1,KEY_UNKNOWN)` (300), `REKEY_SA(SPI_1,KEY_MASTER_MAX)`.
- D0/D1: `APPLY_VALID`, `APPLY_NO_ACTIVE_SA`, `PROC_VALID`, `PROC_BAD_SPI`, `PROC_BAD_MAC`,
  `PROC_REPLAYED_SN`, `PROC_SN_OUT_OF_WINDOW`, `PROC_TRUNCATED`, `PROC_FUTURE_SN`,
  `PROC_WRONG_KEYSTATE`. No `PROC_BAD_PAD` (pl_len 0), as for the other engines.

RESET state: master key 0 Active; session keys 1 (`KEY_A`) and 2 (`KEY_B`) installed and Active,
key 3 installed and never activated; SPI_1 Unkeyed on (3,4); SPI 62 Operational on (3,5) bound to
key 3 (target of `PROC_WRONG_KEYSTATE`). `KEY_B` stays Active (not Pre-Activation as in the shared
binding) because of the spent-key rule, see above.

GLUE added (all marked in `harness/sdls_harness.ml`):
- Key-management PDUs are routed by PID to `Otar.receive` / `activation` / `deactivation` /
  `destruction`, with the table 6-1 managed parameters (32-byte keys, 16-byte MAC).
- The data plane's `Keystore.t` is rebuilt before each frame from the OTAR receiver's Active
  session keys through the library's own `Otar.populate_keystore` (which adds them Pre-active),
  then `Keystore.activate`. So a key Deactivated or Destroyed through OTAR stops working on the
  data plane, and a Pending key never works there.
- The receive channel (GVCID) is read from the TC primary header.

Dialect: the library keeps ONE sequence-number field per SA for both directions (`protect_frame`
advances the same `arsn` that `unprotect_frame` checks), so frames are minted on a copy of the
Recipient's SA with a chosen sequence number (and IV = that number) and the copy is never stored
back, the same "chosen-counter mint" as the CryptoLib harness. Only ProcessSecurity moves SPI_1's
ARSN. `APPLY_VALID` = `select_transmit` + `protect_frame` with the Recipient's keys; the `PROC_*`
frames are minted with the Initiator's key copies (updated after an accepted OTAR), or sent as the
same layout with a zero MAC when no key is bound.

Create SA: the harness applies `Sa.incoming Create` to `Sa.disabled`'s default config, not the PDU's
parameters (the library has no handler that applies them). The SA therefore always has the
default shape: AES-256-GCM + CMAC, 12-byte IV, 16-byte MAC, 4-byte SN, window 1024, abm All, before
and after CREATE (no CryptoLib-style `mirror` problem). `SET_ARSNW(SPI_1)` sets the window to 5.

Expect in the models (library code, read 2026-10-21, not yet a finding): `Sa.check_anti_replay`
accepts every sequence number above the high-water mark with no upper bound, so
`PROC_SN_OUT_OF_WINDOW` and `PROC_FUTURE_SN` are likely accepted where CryptoLib refuses them.

AEAD alphabet (2026-11-06): the catalogue gained the DATA-PLANE PROTECTION parameter and the D9
batch (`PROC_CT_BITFLIP` / `PROC_IV_CHANGED` / `PROC_IV_REUSED`, catalogue/alphabet.txt). The
CryptoLib adapter realizes it under `AUTOSDLS_DP=aead`. This adapter should advertise D9 once
its harness mints AEAD frames itself: the default SA shape is already AEAD (above), and
`protect_frame` gives the mapper the exact AAD/tag rule to reproduce; the SN field stays in the
shape here (unlike CryptoLib's aead reshape), so this adapter would keep the SN family and add
D9 rather than swap.

## 2026-10-27: anti-replay D2/D6 symbols (image autosdls-adapter-ocaml-sdls:rr)

New CAPS, the CryptoLib harness's D2/D6 contract mirrored exactly:
- D2: `PROC_SAVED` (the saved slot again: the last successful apply, survives PROC_VALID, the next
  apply overwrites it), `PROC_SN_WINDOW_EDGE` (last+arsnw), `PROC_SN_ZERO`, `PROC_SN_MAX`
  (the SN mask), `PROC_SN_PREVIOUS` (last-1).
- D6: `CAPTURE_FRAME` (copy the saved bytes to a frozen slot; later applies leave it untouched),
  `PROC_CAPTURED` (deliver the frozen bytes unchanged, as often as asked), `OTAR_ALT(KEY_A)`
  (uploads 0xA6 where OTAR uploads 0x5A, so a rotation is observable).
- RESET clears both slots; `NO_FRAME` (-10000) is a harness outcome (empty slot), not an
  ocaml-sdls rejection. FSR gained `captured` (slot occupancy) and `key_a_material`
  (0 other, 1 = 0x5A, 2 = 0xA6).

Hand-check (line protocol, transcript in Data/private/ocaml-sdls-rr-2026-10-27/):
- capture pair: after APPLY_VALID + CAPTURE_FRAME the first PROC_CAPTURED is OK, the second
  23 ANTI_REPLAY_FAILURE; a later APPLY_VALID leaves the slot frozen (PROC_CAPTURED still
  delivers the old SN, 23); PROC_SAVED then delivers the new apply's bytes, OK. RESET answers
  NO_FRAME on all three slot symbols. PROC_SAVED twice (first OK, then 23) is the ATK-L05 shape.
- OTAR_ALT is accepted even on a key bound to an Operational SA (CryptoLib v1.5.1 refuses, -61):
  the key goes Pending (key_a=0, key_a_material=2). OTAR_ALT + ACTIVATE_KEY puts 0xA6 in the
  keystore: captured and saved bytes answer 22 AUTH_FAILURE, a fresh PROC_VALID answers OK
  (the key-rotation control; before ACTIVATE_KEY it is 21 MISSING_KEY, the pending key is not
  in the keystore).
- SET_ARSN encodes four zero bytes, so it resets the anchor: after capture and consume,
  SET_ARSN + PROC_CAPTURED answers OK: the frozen frame is re-accepted under the same key.
  That is the DP-6 shape on this SUT (the same-key REKEY recipe is blocked by the spent-key
  rule; SET_ARSN and DELETE+CREATE are the anchor-reset paths left).
- SN boundaries (window 5 via SET_ARSNW): PROC_SN_WINDOW_EDGE (high+5) OK,
  PROC_SN_OUT_OF_WINDOW (high+6) OK, PROC_FUTURE_SN (high+4096) OK: the 2026-10-21
  Sa.check_anti_replay lead is confirmed by hand, there is no upper bound. The low side is a
  sliding window: PROC_SN_PREVIOUS on an unseen old SN is OK (repeat 23), PROC_SN_ZERO after
  SN 1 is OK (0 is unseen and below the high-water mark, which does not move).
- PROC_SN_MAX: the mint at the SN mask fails inside protect (0xFFFFFFFF is not a protectable
  counter), so the zero-MAC template is delivered and the answer is 22 AUTH_FAILURE. The
  receiver-side max-SN boundary is not reachable through this symbol on this SUT.

Harness fix found by the hand-check (AGENTS rule 2, the harness-held-frames class): PROC_VALID
reused the applied frame while its ARSN was in-window, even when the frame's key material was
stale. After OTAR(KEY_A) (or OTAR_ALT) + ACTIVATE_KEY the first PROC_VALID delivered the
old-material bytes and answered 22 AUTH_FAILURE; the second, forced to re-mint, answered OK.
valid_frame now also requires the mint context to hold: a ground generation bumped by every
accepted OTAR upload, plus the SA key binding (changed by Rekey). CryptoLib is not affected
(its harness mints from the SUT's own keyring). Latent in the 2026-10-21 campaign only for
learned words mixing OTAR or REKEY(KEY_B) with PROC_VALID; those models were not re-run.

## 2026-10-29: A5 value bindings (image autosdls-adapter-ocaml-sdls:a5-2026-10-29)

The A5 symbols `SET_ARSN(SPI_1,ARSN_MAX)`, `SET_ARSNW(SPI_1,ARSNW_ONE)`, `SET_ARSNW(SPI_1,ARSNW_MAX)`
were in the shared alphabet but "binding not implemented" here, so every learned model that carried
them held dead REFUSED edges (the rr mid cells included). Now implemented: ARSNW_ONE writes 1,
ARSNW_MAX writes 255 (plain SET_ARSNW stays 5), ARSN_MAX writes a 4 x 0xFF anchor; params are
trimmed so the alphabet's "SPI_1, ARSNW_MAX" spelling binds too. Regression: the 2026-10-29 probe
transcript (controls/attack-monitor-probes-2026-10-29.txt) is byte-identical on :rr and :a5.
The rr campaign's models were built on :rr and are not re-run.

What the new bindings measured (findings/ocaml-setarsnw-forgets-seen-marks.txt): a Set ARSNW at
any size (1, 5, 255) erases the seen-marks of consumed SNs below the anchor, so a captured frame
is re-accepted after each resize (repeatable at will). CryptoLib v1.5.1 refuses at every size.
Also closed that day: the DP-8 stub (properties/) had no dfa, which broke every Java
property-catalogue load since 2026-10-28 (rr mid cells wmethod-ctrl / lsharp-s0 rc=1); completed
with a requires-PROC_FORGE monitor, NOT_APPLICABLE on all current models.

## 2026-10-27 (evening): memory leak per crypto operation, and re-exec at RESET (image :rr, rebuilt 22:29)

The mid-tier learn run ttt-s0 died against the leak: its container's anonymous memory reached
30 GiB in 2.5 h (58,580 queries, 28.5 M traced ops, about 0.5 MiB per query), OOM-bound long
before the 6 h cell timeout. The leak is in the crypto stack the library sits on (nox-crypto
secret slab/lease machinery; `Crypto.Cmac.mac` does destroy the ECB key it derives, so the
retention is deeper): every operation that reaches AES/CMAC retains about 2 KiB, SA-management
operations alone do not grow. Finding record with both PoCs (campaign run + independent
line-protocol probes): `Data/private/ocaml-sdls-rr-2026-10-27/findings/memory-leak-2026-10-27.md`.

Harness mitigation (does not touch the library): the process re-execs itself at a RESET
boundary every `AUTOSDLS_EXEC_RESET_EVERY` resets (default 2000, 0 disables). A fresh process
is exactly the post-RESET state (both run `reset ()` on empty tables), exec keeps the client's
pipes, and the reply precedes the call, so the protocol is byte-identical; the leaked memory
dies with the old image. stdin is read through an explicit buffer over fd 0 (not In_channel)
so the boundary can see whether input is already buffered locally: a synchronous client (the
adapter client) always has a drained buffer at a boundary, a piped script never does and
simply never re-execs. Verified: synchronous transcripts identical with a re-exec at every
RESET; piped scripts byte-identical; the container stays at about 7 MiB over 20 k iterations
with the boundary every 200 resets. The pre-mitigation build is preserved as image
`:d6-2026-10-27` for reproducing the leak. The earlier hand-check (above) is unaffected: the
mitigation changes no answer, only where the process image comes from.
