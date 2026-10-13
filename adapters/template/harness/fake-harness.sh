#!/usr/bin/env bash
# Reference implementation of adapter-api/PROTOCOL.md v1 — and the fixture the conformance kit
# and the core's unit tests run against. It simulates the CCSDS 355.1-B-1 fig 2-2 SA lifecycle
# (Unkeyed -> Keyed -> Operational) with guards enforced, so a learner pointed at it produces
# the 3-state reference model. The data-plane symbols (batch D, catalogue/alphabet.txt) are
# scripted the way the standard answers them: ApplySecurity only on an Operational SA
# (355.0-B-2 §3.2), ProcessSecurity refuses a frame on a non-Operational SA before looking at
# it (Bad SA, 355.1-B-1 §4.2.2.5.4.2), then reports MAC / anti-replay / SPI failures.
#
# OBSERVE reports the lifecycle state the way CryptoLib numbers it (SA_UNKEYED 1 / KEYED 2 /
# OPERATIONAL 3): the readout the template adapter.yaml maps, and — since it is the fake's whole
# state — a state function, so `equivalence.sound_bbc` closes every hypothesis on it.
#
# Status codes follow CryptoLib's crypto_error.h so the template adapter.yaml maps them.
set -u
NAME="${AUTOSDLS_HARNESS_NAME:-template}"
state=unkeyed

reset() { state=unkeyed; }

# Data plane: `code` when the SA is Operational, else the Bad SA answer (-57).
proc() { case "$state" in operational) echo "STATUS $1";; *) echo "STATUS -57 SA_NOT_OPERATIONAL";; esac; }

step() {
  local sym="$1" base
  base="${sym%%(*}"
  case "$base" in
    REKEY_SA)
      case "$state" in unkeyed) state=keyed; echo "STATUS 0 SUCCESS";; *) echo "STATUS -57 SA_NOT_OPERATIONAL";; esac;;
    START_SA)
      case "$state" in keyed) state=operational; echo "STATUS 0 SUCCESS";; *) echo "STATUS -57 SA_NOT_OPERATIONAL";; esac;;
    STOP_SA)
      case "$state" in operational) state=keyed; echo "STATUS 0 SUCCESS";; *) echo "STATUS -57 SA_NOT_OPERATIONAL";; esac;;
    EXPIRE_SA)
      case "$state" in keyed) state=unkeyed; echo "STATUS 0 SUCCESS";; *) echo "STATUS -57 SA_NOT_OPERATIONAL";; esac;;
    # D0 / D1 — data plane (frames on SPI_1)
    APPLY_VALID)
      case "$state" in operational) echo "STATUS 0 SUCCESS";; *) echo "STATUS -8 NO_OPERATIONAL_SA";; esac;;
    APPLY_NO_ACTIVE_SA)    echo "STATUS -8 NO_OPERATIONAL_SA";;   # GVCID_1 never has an SA
    PROC_VALID)            proc "0 SUCCESS";;
    PROC_BAD_MAC)          proc "-21 MAC_VALIDATION_ERROR";;
    PROC_BAD_PAD)          proc "-21 MAC_VALIDATION_ERROR";;      # the pad length is authenticated
    PROC_BAD_SPI)          echo "STATUS -56 SPI_INDEX_OOB";;       # unknown SPI: rejected in any state
    PROC_REPLAYED_SN)      proc "-13 ARSN_OUTSIDE_WINDOW";;
    PROC_SN_OUT_OF_WINDOW) proc "-13 ARSN_OUTSIDE_WINDOW";;
    PROC_FUTURE_SN)        proc "-13 ARSN_OUTSIDE_WINDOW";;
    PROC_TRUNCATED)        proc "-40 INPUT_FRAME_TOO_SHORT_FOR_TC_STANDARD";;
    PROC_WRONG_KEYSTATE)   echo "STATUS -61 KEY_STATE_INVALID";;   # an Operational SA on a non-Active key
    *) echo "STATUS -1 ERROR";;
  esac
}

while IFS= read -r line; do
  set -- $line
  case "${1:-}" in
    HELLO)   echo "AUTOSDLS 1 $NAME";;
    CAPS)    echo "CAPS REKEY_SA(SPI_1,KEY_A) START_SA(SPI_1) STOP_SA(SPI_1) EXPIRE_SA(SPI_1)" \
                  "APPLY_VALID APPLY_NO_ACTIVE_SA PROC_VALID PROC_BAD_SPI PROC_BAD_MAC PROC_REPLAYED_SN" \
                  "PROC_SN_OUT_OF_WINDOW PROC_BAD_PAD PROC_TRUNCATED PROC_FUTURE_SN PROC_WRONG_KEYSTATE";;
    RESET)   reset; echo "OK";;
    STEP)
      if [ -z "${2:-}" ]; then echo "ERROR STEP needs a symbol"
      elif [[ "$2" == *"SPI_CTRL"* ]]; then echo "REFUSED reserved carrier SPI"
      else step "$2"; fi;;
    OBSERVE) case "$state" in unkeyed) echo "FSR sa_state=1";; keyed) echo "FSR sa_state=2";; *) echo "FSR sa_state=3";; esac;;
    QUIT)    echo "BYE"; exit 0;;
    *)       echo "ERROR unknown request";;
  esac
done
exit 0
