#!/usr/bin/env python3
"""CryptoLib v1.5 frame regression checks. Pass the harness command as arguments.

The frame type is read from CAPS: with AUTOSDLS_FRAME=tm the TC-only D4/D5 symbols are absent, the
shared checks run on TM frames, and a TM block checks the receiver's SA-state guard.
With AUTOSDLS_DP=aead, checks valid GCM traffic and ciphertext/IV/tag authentication."""
import select
import subprocess
import sys
import tempfile


def check(command):
    with tempfile.TemporaryFile(mode="w+") as errors:
        p = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=errors, text=True, bufsize=1)
        try:
            def request(line):
                p.stdin.write(line + "\n")
                p.stdin.flush()
                if not select.select([p.stdout], [], [], 15)[0]:
                    raise AssertionError("harness timed out: " + line)
                reply = p.stdout.readline().strip()
                assert reply, "harness exited: " + line
                return reply

            def step(symbol, expected=0):
                reply = request("STEP " + symbol)
                assert reply.startswith("STATUS "), (symbol, reply)
                code = int(reply.split()[1])
                assert code == expected, (symbol, expected, reply)

            def observe():
                return dict(field.split("=", 1) for field in request("OBSERVE").split()[1:])

            def reset():
                assert request("RESET") == "OK"
                state = observe()
                assert (state["saved"], state["applied"], state["tx_sn"], state["rx_sn"]) == ("0", "0", "2", "0" if aead else "1"), state

            def operational():
                reset()
                step("REKEY_SA(SPI_1,KEY_A)")
                step("START_SA(SPI_1)")

            assert request("HELLO").startswith("AUTOSDLS 1 ")
            caps = request("CAPS").split()
            aead = "PROC_CT_BITFLIP" in caps
            if aead:
                for symbol in ("PROC_CT_BITFLIP", "PROC_IV_CHANGED", "PROC_BAD_MAC"):
                    operational()
                    step("PROC_VALID")
                    step(symbol, -21)
                    step("PROC_VALID")
                operational()
                step("PROC_VALID")
                step("PROC_IV_REUSED", -23)
                assert request("QUIT") == "BYE"
                assert p.wait(timeout=15) == 0
                print("data plane: AEAD valid traffic, ciphertext/IV/tag authentication and IV replay passed")
                return
            tc_only = ["PROC_FL_ZERO", "PROC_FL_SHORT", "PROC_FL_LONG", "PROC_FL_MAX",
                       "PROC_LEN_MIN_MINUS_1", "PROC_HDR_ONLY",
                       "APPLY_FL_ZERO", "APPLY_FL_SHORT", "APPLY_FL_LONG", "APPLY_FL_MAX",
                       "APPLY_LEN_MIN_MINUS_1", "APPLY_HDR_ONLY", "APPLY_OVERSIZE"]
            tm = "PROC_FL_ZERO" not in caps
            for symbol in ["PROC_SAVED", "PROC_SN_WINDOW_EDGE", "PROC_SN_ZERO",
                           "PROC_SN_MAX", "PROC_SN_PREVIOUS", "APPLY_TX_VALID", "PROC_VALID"] + ([] if tm else tc_only):
                assert symbol in caps, (symbol, caps)
            if tm:
                for symbol in tc_only + ["PROC_BAD_FECF", "PROC_NO_FECF", "PROC_BAD_MAPID"]:
                    assert symbol not in caps, (symbol, caps)
                    assert request("STEP " + symbol).startswith("REFUSED"), symbol

            for _ in range(2):
                operational()
                step("PROC_SAVED", -10000)
                step("APPLY_TX_VALID")
                assert (observe()["tx_sn"], observe()["rx_sn"]) == ("3", "1")
                step("PROC_VALID")
                assert observe()["rx_sn"] == "2"
                step("PROC_SAVED", -13)
                step("APPLY_TX_VALID")
                assert (observe()["tx_sn"], observe()["rx_sn"]) == ("4", "2")
                step("PROC_SAVED")
                step("PROC_SAVED", -13)

                operational()
                step("APPLY_VALID")
                assert observe()["tx_sn"] == "2"
                step("STOP_SA(SPI_1)")
                step("PROC_SAVED", -57)
                step("APPLY_TX_VALID", -8)
                assert observe()["saved"] == "1"
                step("START_SA(SPI_1)")
                step("PROC_SAVED")
                step("PROC_SAVED", -13)

                operational()
                step("PROC_SN_WINDOW_EDGE")
                assert observe()["rx_sn"] == "6"
                step("PROC_SN_OUT_OF_WINDOW", -13)
                step("PROC_SN_PREVIOUS", -13)
                step("PROC_SN_MAX", -13)
                step("SET_ARSN(SPI_1,ARSN_MAX)")
                step("PROC_SN_ZERO")
                assert observe()["rx_sn"] == "0"
                step("PROC_VALID")
                reset()
                step("PROC_SAVED", -10000)

            # AUTOSDLS_PROFILE=afl (CAPS then carries the profile-only D4 symbols): every
            # operational() above already sent its EP commands over the profile's segment-header
            # + FECF carrier; here the data plane must accept a valid profile frame and reject
            # one whose FECF was flipped (-12 INVALID_FECF).
            if "PROC_BAD_FECF" in caps:
                operational()
                step("PROC_VALID")
                assert observe()["rx_sn"] == "2"
                step("PROC_BAD_FECF", -12)
                print("data plane: profile round-trip (segment header + FECF) passed")

            # AUTOSDLS_FRAME=tm: the PROC_* frame is minted from the sender's side (valid MAC in any
            # receiver state), so a non-Operational SA must be refused for its state (-57), not for
            # its MAC; before START_SA binds SPI_1 to the channel, 1.5 refuses the GVCID (-99).
            if tm:
                reset()
                step("PROC_VALID", -99)
                operational()
                step("PROC_VALID")
                step("PROC_BAD_MAC", -21)
                step("PROC_REPLAYED_SN", -13)
                step("PROC_TRUNCATED", -76)
                step("STOP_SA(SPI_1)")
                step("PROC_VALID", -57)
                step("EXPIRE_SA(SPI_1)")
                step("PROC_VALID", -57)
                print("data plane: TM receive guards (SA state, MAC, anti-replay, length) passed")

            operational()
            step("APPLY_VALID")
            step("CAPTURE_FRAME")
            step("APPLY_VALID")
            step("PROC_CAPTURED")  # frame generation must not consume first delivery
            step("PROC_CAPTURED", -13)

            # PROC_VALID uses current material; replay slots retain the original bytes.
            for apply in ("APPLY_VALID", "APPLY_TX_VALID"):
                for upload in ("OTAR(KEY_A)", "OTAR_ALT(KEY_A)"):
                    operational()
                    step(apply)
                    step("CAPTURE_FRAME")
                    step("STOP_SA(SPI_1)")
                    step("EXPIRE_SA(SPI_1)")
                    step("DEACTIVATE_KEY(KEY_A)")
                    step(upload)
                    step("ACTIVATE_KEY(KEY_A)")
                    step("REKEY_SA(SPI_1,KEY_A)")
                    step("START_SA(SPI_1)")
                    step("PROC_VALID")
                    step("PROC_CAPTURED", -21)
                    step("PROC_SAVED", -21)

            operational()
            step("CAPTURE_FRAME", -10000)
            step("PROC_CAPTURED", -10000)
            step("APPLY_TX_VALID")
            step("CAPTURE_FRAME")
            step("PROC_CAPTURED")
            step("APPLY_TX_VALID")
            step("PROC_CAPTURED", -13)  # a new apply must not replace the captured bytes
            step("PROC_VALID")
            reset()
            step("PROC_CAPTURED", -10000)
            assert observe()["captured"] == "0"
            step("OTAR(KEY_A)")
            assert observe()["key_a_material"] == "1"
            step("OTAR_ALT(KEY_A)")
            assert observe()["key_a_material"] == "2"
            step("OTAR(KEY_A)")
            assert observe()["key_a_material"] == "1"

            assert request("QUIT") == "BYE"
            assert p.wait(timeout=15) == 0
            print("data plane: sender progression, receiver isolation, exact replay, lifecycle, boundaries and reset passed")
        except Exception:
            errors.seek(0)
            print(errors.read(), file=sys.stderr)
            raise
        finally:
            if p.poll() is None:
                p.kill()
            p.wait()


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: test_data_plane.py <harness command> [args ...]")
    check(sys.argv[1:])
