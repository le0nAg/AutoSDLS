#!/usr/bin/env python3
"""CryptoLib v1.5 frame regression checks. Pass the harness command as arguments."""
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
                assert (state["saved"], state["applied"], state["tx_sn"], state["rx_sn"]) == ("0", "0", "2", "1"), state

            def operational():
                reset()
                step("REKEY_SA(SPI_1,KEY_A)")
                step("START_SA(SPI_1)")

            assert request("HELLO").startswith("AUTOSDLS 1 ")
            caps = request("CAPS").split()
            for symbol in ["PROC_SAVED", "PROC_SN_WINDOW_EDGE", "PROC_SN_ZERO",
                           "PROC_SN_MAX", "PROC_SN_PREVIOUS", "APPLY_TX_VALID",
                           "PROC_FL_ZERO", "PROC_FL_SHORT", "PROC_FL_LONG", "PROC_FL_MAX",
                           "PROC_LEN_MIN_MINUS_1", "PROC_HDR_ONLY",
                           "APPLY_FL_ZERO", "APPLY_FL_SHORT", "APPLY_FL_LONG", "APPLY_FL_MAX",
                           "APPLY_LEN_MIN_MINUS_1", "APPLY_HDR_ONLY", "APPLY_OVERSIZE"]:
                assert symbol in caps, (symbol, caps)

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
