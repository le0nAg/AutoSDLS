/*
 * AutoSDLS adapter harness for NASA CryptoLib - implements adapter-api/PROTOCOL.md v1.
 *
 * Concretization happens here (abstract symbol -> CCSDS 355.1-B-1 EP command PDU in a TC
 * carrier frame) with the adapter-private builder ep_build.c. CryptoLib itself is behind
 * sul_shim.c; this file never touches its structs. Nothing outside adapters/cryptolib/ is
 * needed to build or change this adapter (adapter-api/codec-c is only the test oracle).
 *
 * Bindings (catalogue/alphabet.txt "BINDINGS"), fixed for the whole run:
 *   SPI_1        -> TARGET_SPI 14 (CryptoLib's built-in "EP Testing SA", pre-loaded SA_UNKEYED)
 *   SPI_CTRL     -> the carrier SAs, SPI 0 (plaintext) and SPI 63 (authenticated): REFUSED
 *                   (self-destructive; PROTOCOL.md §4 rule 4)
 *   SPI_UNBOUND  -> 60000, outside CryptoLib's SA table
 *   KEY_A        -> key 128: first session slot of the internal key ring, pre-loaded ACTIVE.
 *                   (The AALpy prototype sent an all-zero Rekey payload, i.e. key 0, a MASTER
 *                   key; key management refuses ids below MKID_MAX, so KEY_A had to move.)
 *   KEY_B        -> key 132, pre-loaded PREACTIVE and never activated ("rekey with a non-Active key")
 *   KEY_UNKNOWN  -> key 300, outside the ring (NUM_KEYS 256)
 *   OTAR master  -> key 0 (ACTIVE master key), a harness constant, not a symbol parameter
 *   Boundary values (batches A4 / A5 / B2, notes/improvements.md §1a; crypto_config.h):
 *   SPI_MIN      -> 0, the clear carrier: executed under the authenticated carrier, REFUSED
 *                   under AUTOSDLS_CARRIER=clear (where it is SPI_CTRL)
 *   SPI_MAX      -> 63 = NUM_SA-1, the authenticated carrier: executed under the clear carrier,
 *                   REFUSED under auth. Each is in CAPS only where it is executed.
 *   SPI_OOB      -> 64 = NUM_SA (first index past the table), SPI_MAX16 -> 65535
 *   KEY_MASTER_MAX -> 127 = MKID_MAX-1, KEY_RING_MAX -> 255 = NUM_KEYS-1, KEY_RING_OOB -> 256
 *   ARSN_MAX     -> 0xFFFF (SA 14 has arsn_len 2), ARSNW_ONE -> 1, ARSNW_MAX -> 255 (1 byte)
 *   START_SA_EDGEARSN: carrier ARSN = last accepted + SUL_CARRIER_ARSNW (last value inside
 *                   the window; FUTUREARSN is one past it). Authenticated carrier only.
 *
 * Data plane (batch D, notes/prompt-dataplane-diff-security.md): frames on SPI_1 minted by
 * CryptoLib's own ApplySecurity and fed to its ProcessSecurity, the way the authenticated carrier
 * already works. SPI_1 is the SA whose lifecycle A0 learns, reshaped at init to an
 * authentication-only SA on KEY_A (sul_shim.c); its channel is the GVCID START_SA(SPI_1) binds it
 * to, (tfvn 0, scid 0, vcid 0). GVCID_1 of APPLY_NO_ACTIVE_SA is (0, 1, 1): managed, never an SA.
 *   APPLY_VALID      ApplySecurity on the channel with the next sequence number; the frame is kept
 *                    as the "last applied frame" until PROC_VALID consumes it (RESET drops it).
 *   APPLY_TX_VALID   ApplySecurity with an independent sender ARSN, initially 2; retains the
 *                    increment CryptoLib performs while leaving the receiver ARSN untouched.
 *   PROC_SAVED       identical bytes from the last successful apply, retained across processing;
 *                    NO_FRAME before any successful apply. RESET clears the saved bytes.
 *   CAPTURE_FRAME    copy the saved bytes to a separate slot; later applies leave it untouched.
 *   PROC_CAPTURED    deliver that capture unchanged; NO_FRAME when empty. RESET clears it.
 *   OTAR_ALT(KEY_A)  upload 32 bytes of 0xA6, distinct from OTAR's 0x5A, over the same carrier.
 *   PROC_SN_WINDOW_EDGE / PROC_SN_ZERO / PROC_SN_MAX / PROC_SN_PREVIOUS
 *                    receiver ARSN + window / 0 / 65535 / receiver ARSN - 1 (16-bit arithmetic).
 *   PROC_VALID       the last applied frame while it is still fresh for the receiver (PROC_SAVED
 *                    and the D2 probes can make it stale), else a freshly minted one: a valid
 *                    frame arriving at ProcessSecurity is never a replay.
 *   PROC_BAD_MAC / PROC_BAD_SPI / PROC_TRUNCATED / PROC_WRONG_KEYSTATE
 *                    byte mutations of the valid frame (last MAC byte flipped / SPI_UNBOUND /
 *                    cut after the sequence number / SPI 62, an Operational SA on KEY_B).
 *   PROC_REPLAYED_SN / PROC_SN_OUT_OF_WINDOW / PROC_FUTURE_SN
 *                    re-minted with sequence number = last accepted / last + window + 1 /
 *                    last + 4096, read from the SUT's SA at step time (SET_ARSN / SET_ARSNW move
 *                    them). The MAC covers the number, so these cannot be byte mutations.
 *   When ApplySecurity refuses to mint (SA not Operational, key not Active, an SA CREATE_SA(SPI_1)
 *   rebuilt without an authentication mask) the PROC_* symbols feed a frame of the same layout
 *   with an unset MAC, so the answer is always ProcessSecurity's own reason and never a
 *   REFUSED, which would sink the rest of the query (PROTOCOL.md §2).
 *   PROC_BAD_PAD is not in CAPS: an authentication-only SA has no Pad Length field.
 *   Not sound under AUTOSDLS_RESET=sequence (its CREATE_SA leaves the mask-less shape); with
 *   batch A4 an SA started on SPI_MIN shares the zero GVCID and ApplySecurity would pick it first.
 *
 * Per-key data plane (batch D8, rule fixed 2026-11-04 before any D8 run). A SUT-minted frame
 * always carries the MAC of whatever key the SA names at mint time (ApplySecurity and
 * ProcessSecurity both write only the AAD through the same CMAC, dp_mac.c header), so
 * PROC_VALID can only ever confirm the SUT's own current binding. D8 makes the mapper the
 * protector, so the learned model shows which key id the receiver really honours:
 *   PROC_VALID_KEY_A / PROC_VALID_KEY_B
 *                    the SPI_1 layout of template_data() with a fresh SN (data_sn(SN_NEXT):
 *                    never a replay, does not consume g_applied), the MAC computed by the
 *                    HARNESS (dp_mac.c) over frame[0 .. flen - trailer - DATA_MAC_LEN): the
 *                    exact AAD ProcessSecurity authenticates (crypto_tc.c:1702/1728, all-ones
 *                    ABM), under the CURRENT ring material of key 128 / key 132
 *                    (sul_key_value: follows OTAR / OTAR_ALT / DESTROY). The key ID is the
 *                    symbol's variable; primitive and bytes are the mapper's, never the
 *                    SUT's (build_otar's cryptography_if precedent is deliberately NOT
 *                    followed here). No ring entry or mint failure: the unset-MAC frame is
 *                    delivered and the SUT answers its own reason, never a REFUSED.
 *   Control (rules out mapper AAD/FECF bugs): pre-rotation PROC_VALID_KEY_A on the
 *   Operational SA answers OK. Expected on the v1.5.x family from source reading
 *   (Crypto_TC_Get_Keys uses akid; Rekey writes only ekid): after REKEY_SA(SPI_1,KEY_B),
 *   KEY_A stays OK and KEY_B answers -21, the CMAC old-key behaviour of the akid finding.
 *   TC only: not offered on tm/aos until a TM mint exists (the TM AAD rule differs,
 *   crypto_tm.c).
 *
 * AEAD data plane (batch D9 + the AUTOSDLS_DP campaign parameter, catalogue "DATA-PLANE
 * PROTECTION", rule fixed 2026-11-06 before any D9 run). AUTOSDLS_DP=aead reshapes SPI_1 at
 * init into an authenticated-encryption SA (sul_shim.c shape_aead: est=1 AES-256-GCM on the
 * ekid, 12-byte IV in the security header, NO sequence-number field, 16-byte tag): layout
 * TC header (+seg) | SPI 2 | IV 12 | ciphertext | tag 16 | (FECF), AAD = the frame prefix
 * through the IV field, payload EXCLUDED (crypto_tc.c:430-478). Anti-replay is the IV window
 * (Crypto_window takes only strictly-newer values), so the freshness symbols sync the stored
 * IV to one-behind the delivered frame (sul_iv_lag) and the replay probes deliver without
 * sync, keeping every verdict on the property its name carries:
 *   PROC_CT_BITFLIP  one ciphertext-body bit flipped, tag intact (the malleability probe).
 *   PROC_IV_CHANGED  one IV byte changed, tag and everything else intact (IV-integrity probe).
 *   PROC_IV_REUSED   a distinct mapper-minted frame under the SAME key and the SAME IV the
 *                    receiver stores (dp_aead.c; the nonce-reuse probe). Refusal expected:
 *                    OK would be two accepted ciphertexts under one key/IV pair.
 *   PROC_BAD_MAC flips a TAG byte under aead (DATA_MAC_LEN 16 either way); PROC_TRUNCATED
 *   cuts after the IV (the aead security header); PROC_VALID / PROC_SAVED keep their
 *   meanings (PROC_VALID mints + syncs; PROC_SAVED replays without sync, expected refusal).
 *   The D2/D0 SN family is NOT offered under aead (the SA declares no sequence number: the
 *   IV window is the whole freshness contract); D9 is not offered under mac. D8 KEY_A/KEY_B
 *   mint GCM themselves under aead (dp_aead.c, AAD as above). TC only, like D8.
 *
 * Malformed-frame symbols (batches D4 receive / D5 transmit). Derivation rule, fixed 2026-10-11
 * before any D4/D5 run, from the TC frame layout alone (CCSDS 232.0-B / 355.0-B), not from any
 * advisory. Layout as the configuration lays it out:
 *   primary header (5) | segment header (0/1) | SPI (2) | IV | SN | pad | data | MAC | FECF (0/2)
 * N = bytes delivered, F = frame-length field + 1, M = the structural minimum (every header and
 * trailer the SA/channel declares, empty data). Received frames (input to ProcessSecurity):
 *   R1 length field vs delivered bytes, N unchanged:  F = 1 (PROC_FL_ZERO), F = M - 1
 *      (PROC_FL_SHORT), F = N + 1 (PROC_FL_LONG), F = 1024, the field's maximum (PROC_FL_MAX).
 *   R2 delivered bytes vs structure, F consistent:    N = M - 1 (PROC_LEN_MIN_MINUS_1),
 *      N = 5, primary header only (PROC_HDR_ONLY). PROC_TRUNCATED (D0) is the same class.
 *   R3 integrity trailer:  FECF wrong (PROC_BAD_FECF); FECF absent, N and F reduced by 2
 *      (PROC_NO_FECF). Only where the channel has an FECF.
 *   R4 selector fields no symbol covers yet: one unmanaged MAP ID (PROC_BAD_MAPID). Only where the
 *      channel has a segment header. (SPI: PROC_BAD_SPI; GVCID: APPLY_NO_ACTIVE_SA.)
 * Transmitted frames (input to ApplySecurity: primary header | segment header | data | FECF
 * placeholder; M = the headers + FECF, empty data): R1 and R2 the same (APPLY_FL_ZERO,
 * APPLY_FL_SHORT, APPLY_FL_LONG, APPLY_FL_MAX, APPLY_LEN_MIN_MINUS_1, APPLY_HDR_ONLY), plus the one
 * bound the transmit side adds: N such that N + security overhead = max frame size + 1
 * (APPLY_OVERSIZE).
 * Each symbol mutates the frame the state would otherwise carry (receive: the valid frame of
 * valid_frame(); transmit: the valid plaintext) in exactly the property it names. Every integrity
 * field it does not name is recomputed (the FECF). The MAC cannot be: ApplySecurity refuses a
 * frame with a mutated header, and the length checks precede MAC verification in both CryptoLib
 * versions. The answer is CryptoLib's status; a crash is NO_RESPONSE.
 *
 * Malformed EP-field symbols (batches E0 length field / E1 entry count). Derivation rule, fixed
 * 2026-10-21 before any E run, from the EP PDU layout alone (CCSDS 355.1-B-1 §5.3.2: header (1) |
 * EP Data Field Length (2) | data (D bytes)), not from any advisory. Subjects: every B0 directive
 * (OTAR, ACTIVATE_KEY, DEACTIVATE_KEY, DESTROY_KEY), REKEY_SA as the SA-management directive that
 * carries a parameter beyond the SPI (START_SA's PDU is already mutated by A3), and PING for the
 * data-less M&C layout. Each symbol takes the valid PDU of its subject and mutates exactly the
 * property it names; the carrier frame around it stays valid (MAC, ARSN, FECF recomputed).
 *   E0 length field vs delivered data, data unchanged, field in the SUT's unit:
 *      field = 0 (<S>_LEN_ZERO), D - 1 bytes (<S>_LEN_SHORT), D + 1 bytes (<S>_LEN_LONG),
 *      0xFFFF, the field's maximum (<S>_LEN_MAX). ZERO and SHORT need D > 0, so PING has only
 *      LONG and MAX. OTAR_LEN_SHORT is not added: OTAR_BADTLV (B1) is that mutation already.
 *   E1 entry count of the list-carrying PDUs (Activation / Deactivation / Destruction carry a
 *      list of 16-bit key ids, §5.4.3-5.4.5), length field consistent: no entry (<S>_LIST_EMPTY),
 *      and the most entries the EP carrier frame can hold (<S>_LIST_FULL; SUL_MAX_FRAME_SIZE minus
 *      the carrier's headers, SN, MAC and trailer). Every entry is the symbol's key id, so no key
 *      outside the symbol is touched (consecutive ids would reach the carrier's own key, 129).
 * The answer is CryptoLib's status; a crash is NO_RESPONSE. A LIST_FULL entry the SUT rejects
 * logs one M&C event, so on a build with the unbounded log (F3) a crash needs its stack read
 * before it is attributed. Exploration symbols: no property verdict is defined for them.
 *
 * Frame profile (env AUTOSDLS_PROFILE):
 *   default - no FECF, no segment headers: r1-r3's configuration. R3/R4 symbols are not in CAPS.
 *   afl     - the configuration of the AFL++ harness in nasa/CryptoLib PR #442 (commit 7c5fd2c),
 *             restricted to TC: FECF created and checked, segment headers, on every channel;
 *             still no PUS header (it changes EP parsing, not the frame path).
 *
 * Frame type (env AUTOSDLS_FRAME, catalogue/alphabet.txt "FRAME TYPE", added 2026-10-21):
 *   tc (default) - every run before 2026-10-21: the data plane is TC.
 *   tm           - the data-plane symbols (D0-D3, D6) act on TM frames: Crypto_TM_ApplySecurity /
 *                  Crypto_TM_ProcessSecurity on the same SPI_1, the same channel number (0, 0, 0)
 *                  and the same SA lifecycle; the EP carrier stays TC. A TM frame has a fixed
 *                  managed length (SUL_TM_FRAME_LEN) and no frame-length field:
 *                    primary header (6) | SPI (2) | SN (2) | data | MAC (16)
 *                  no OCF, no FECF, no secondary header. The D4/D5 symbols, which mutate the TC
 *                  frame-length field or channel layout, and the afl-profile ones are not offered.
 *                  The frame a PROC_* symbol starts from is minted from the sender's side
 *                  (sul_mint_data_frame sender_view): ApplySecurity runs with SPI_1 forced
 *                  Operational, so the frame carries a valid MAC whatever state the receiver holds.
 *                  On TC the receiver checks the SA state before the MAC, so the unset-MAC template
 *                  is enough there; CryptoLib 1.3.1's TM ProcessSecurity has no state check at all,
 *                  and an unset MAC would answer AUTH_FAILED and hide that (CVE-2025-46673). This is
 *                  the D7 rule's "the harness MACs it with the SA's own key where ApplySecurity
 *                  refuses". APPLY_* stay the SUT's own ApplySecurity on its own state.
 *   aos          - not built yet: HELLO as usual, no data-plane symbol in CAPS.
 *   D7 (TM/AOS frame fields) is not implemented by this adapter yet.
 *
 * SA-state policy (env AUTOSDLS_SA_STATE):
 *   enforce (default) - ProcessSecurity refuses a frame whose SA is not Operational
 *                      (TC_IGNORE_SA_STATE_FALSE), the check DP-4 verifies. The carriers are
 *                      Operational, so nothing in A-C changes.
 *   ignore           - the prototype's TC_IGNORE_SA_STATE_TRUE, for reproduction runs.
 *
 * Carrier policy (env AUTOSDLS_CARRIER):
 *   auth (default) - every EP command travels on SPI 63 with a real HMAC and a 2-byte ARSN,
 *                    the channel 355.1-B-1 §4.3.1.1 prescribes. The frames are minted by
 *                    CryptoLib's own ApplySecurity (sul_mint_auth_frame) and then, for the A2
 *                    symbols, corrupted: *_BADMAC flips a MAC byte, *_STALEARSN re-uses the last
 *                    accepted sequence number, *_FUTUREARSN jumps past the window.
 *   clear          - today's plaintext carrier on SPI 0, byte-identical to the AALpy
 *                    prototype (reproduction gate). The five carrier-mutation symbols are then
 *                    not in CAPS.
 *
 * EP dialect (env AUTOSDLS_EP_DIALECT):
 *   spec (default) - PIDs as CCSDS 355.1 table 5-1 (Rekey SA 0b0110, Set ARSNW 0b0101).
 *   native         - CryptoLib <= 1.3.1, which swaps those two PIDs (PID_REKEY_SA 0x05,
 *                    PID_SET_ARSNW 0x06; fixed upstream in 1.3.2, nasa/CryptoLib#148). Under
 *                    `spec` a 1.3.1 SUT executes the harness's REKEY_SA as Set ARSNW and the SA
 *                    never leaves Unkeyed; `native` lets its SA/key lifecycle be learned.
 *                    It is the only PID difference between 1.3.1 and 1.5.0.
 *
 * RESET policy (env AUTOSDLS_RESET):
 *   reinit (default) - Crypto_Shutdown + Crypto_Init + FSR/log restore: the total reset, the
 *                      only one that is sound once keys and the M&C log are in the alphabet.
 *   sequence         - STOP/EXPIRE/DELETE/CREATE on SPI_1, exactly what the AALpy prototype
 *                      did (CryptoLibMapper.reset); sound for batch A0 only.
 *
 * Reset totality (env AUTOSDLS_RESET_TOTAL, added 2026-10-12):
 *   0 (default) - RESET leaves the SUT's global TC ingest buffer (sdls_frame) as the last
 *                 processed command set it. Reply-producing M&C handlers set its
 *                 hdr.pkt_length, and Crypto_Key_update bounds the key list by that field,
 *                 so a key (de)activation directive is evaluated against the previous
 *                 query's reply framing. This is the behaviour campaigns r1-r4 learned
 *                 (their start state is "primed" by the harness's own startup self-check
 *                 PING, which is a reply producer); kept as the default for reproducibility.
 *   1           - RESET also clears sdls_frame, the one SUT global the re-init path does
 *                 not rebuild, so every query starts from the post-init image. A
 *                 conformance mode: key (de)activation is judged against the frame state a
 *                 freshly initialised library has, not the residue of the self-checks or of
 *                 earlier queries. The startup self-checks still run (they gate the adapter
 *                 contract); only their residue no longer crosses the RESET boundary.
 *
 * Determinism (PROTOCOL.md §4 rule 2): OTAR uses a fixed IV and fixed key material - this is a
 * test harness, not a key management system - so every STEP is a pure function of the query.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "dp_mac.h"
#include "dp_aead.h"
#include "ep_build.h"
#include "sul_shim.h"

#define ADAPTER_NAME     "cryptolib"
#define PROTOCOL_VERSION "1"

/* Must match sul_shim.c. */
#define TARGET_SPI        14
#define CLEAR_CARRIER_SPI 0
#define MANAGED_SCID      0x0003
#define EP_VCID           4
#define UNBOUND_SPI       60000
#define KEY_A_ID          128
#define KEY_B_ID          132
#define KEY_UNKNOWN_ID    300
#define MASTER_KEY_ID     0
/* Boundary bindings (batches A4 / B2), from CryptoLib's crypto_config.h. */
#define SPI_MIN_ID        0      /* SPI_MIN; the clear carrier */
#define SPI_MAX_ID        63     /* NUM_SA - 1; the authenticated carrier (SUL_AUTH_CARRIER_SPI) */
#define SPI_OOB_ID        64     /* NUM_SA */
#define SPI_MAX16_ID      0xFFFF
#define KEY_MASTER_MAX_ID 127    /* MKID_MAX - 1 */
#define KEY_RING_MAX_ID   255    /* NUM_KEYS - 1 */
#define KEY_RING_OOB_ID   256    /* NUM_KEYS */
#define SPI_1_ARSN_LEN    2      /* sa[14].arsn_len */

/* The unit the SUT reads the EP TLV length field in. 1.4+ reads bits; pre-1.4 reads a byte count
 * (Crypto_Key_OTAR: pdu_keys = (pdu_len - 30) / 34, MAC at pdu_len - 16; Crypto_Key_update:
 * pdu_keys = pdu_len / 2). Bits sent to 1.3.x multiply every key count by 8 and move the OTAR MAC
 * offset past the frame. EP_LEN_WRONG is the other unit, for START_SA_LENBYTES. */
#ifdef CRYPTOLIB_V131
#define EP_LEN_UNIT  EP_LEN_BYTES
#define EP_LEN_WRONG EP_LEN_BITS
#else
#define EP_LEN_UNIT  EP_LEN_BITS
#define EP_LEN_WRONG EP_LEN_BYTES
#endif

#define STATUS_NO_FRAME              (-10000) /* harness: no saved frame, no SUT call */
#define STATUS_MAC_VALIDATION_ERROR  (-21)
#define STATUS_AUTHENTICATION_ERROR  (-15)
#define STATUS_ARSN_OUTSIDE_WINDOW   (-13)
#define STATUS_IV_OUTSIDE_WINDOW     (-23)    /* the shivf-window twin of -13 (aead shape) */

static const char *CAPS[] = {
    "CAPTURE_FRAME", "PROC_CAPTURED", "OTAR_ALT(KEY_A)",
    /* A0 */
    "CREATE_SA(SPI_1)", "REKEY_SA(SPI_1,KEY_A)", "START_SA(SPI_1)", "STOP_SA(SPI_1)",
    "EXPIRE_SA(SPI_1)", "DELETE_SA(SPI_1)", "SET_ARSN(SPI_1)", "SET_ARSNW(SPI_1)",
    /* A1 */
    "REKEY_SA(SPI_1,KEY_B)", "REKEY_SA(SPI_1,KEY_UNKNOWN)", "CREATE_SA(SPI_UNBOUND)",
    "START_SA(SPI_CTRL)", "STOP_SA(SPI_CTRL)", "DELETE_SA(SPI_CTRL)", "EXPIRE_SA(SPI_CTRL)",
    /* A3 (bits-native SUT: the bytes encoding is the mutant) */
    "START_SA_TRUNC(SPI_1)", "START_SA_LENBYTES(SPI_1)", "START_SA_LENMISMATCH(SPI_1)",
    "START_SA_ZEROLEN(SPI_1)", "EP_UNDEFINED_PID(SPI_1)", "EP_WRONG_SG(SPI_1)",
    /* B0 + B1 */
    "OTAR(KEY_A)", "ACTIVATE_KEY(KEY_A)", "DEACTIVATE_KEY(KEY_A)", "DESTROY_KEY(KEY_A)",
    "ACTIVATE_KEY(KEY_UNKNOWN)", "DEACTIVATE_KEY(KEY_UNKNOWN)", "OTAR_BADMAC(KEY_A)", "OTAR_BADTLV(KEY_A)",
    /* C0 + C1 (minus the carrier mutation) */
    "PING", "LOG_STATUS", "DUMP_LOG", "ERASE_LOG", "SELF_TEST", "ALARM_RESET", "EP_UNDEFINED_PID_MC",
    /* A4: SPI boundaries that are never a carrier */
    "CREATE_SA(SPI_OOB)", "REKEY_SA(SPI_OOB,KEY_A)", "START_SA(SPI_OOB)", "STOP_SA(SPI_OOB)",
    "EXPIRE_SA(SPI_OOB)", "DELETE_SA(SPI_OOB)", "SET_ARSN(SPI_OOB)", "SET_ARSNW(SPI_OOB)",
    "CREATE_SA(SPI_MAX16)", "REKEY_SA(SPI_MAX16,KEY_A)", "START_SA(SPI_MAX16)", "STOP_SA(SPI_MAX16)",
    "EXPIRE_SA(SPI_MAX16)", "DELETE_SA(SPI_MAX16)", "SET_ARSN(SPI_MAX16)", "SET_ARSNW(SPI_MAX16)",
    /* A5: ARSN / window values on SPI_1 */
    "SET_ARSN(SPI_1,ARSN_MAX)", "SET_ARSNW(SPI_1,ARSNW_ONE)", "SET_ARSNW(SPI_1,ARSNW_MAX)",
    /* B2: key-id boundaries */
    "OTAR(KEY_MASTER_MAX)", "ACTIVATE_KEY(KEY_MASTER_MAX)", "DEACTIVATE_KEY(KEY_MASTER_MAX)",
    "DESTROY_KEY(KEY_MASTER_MAX)", "REKEY_SA(SPI_1,KEY_MASTER_MAX)",
    "OTAR(KEY_RING_MAX)", "ACTIVATE_KEY(KEY_RING_MAX)", "DEACTIVATE_KEY(KEY_RING_MAX)",
    "DESTROY_KEY(KEY_RING_MAX)", "REKEY_SA(SPI_1,KEY_RING_MAX)",
    "OTAR(KEY_RING_OOB)", "ACTIVATE_KEY(KEY_RING_OOB)", "DEACTIVATE_KEY(KEY_RING_OOB)",
    "DESTROY_KEY(KEY_RING_OOB)", "REKEY_SA(SPI_1,KEY_RING_OOB)",
    /* D0 + D1: data plane on SPI_1 (minus PROC_BAD_PAD: no pad field on an authentication-only SA) */
    "APPLY_VALID", "APPLY_NO_ACTIVE_SA", "PROC_VALID", "PROC_BAD_SPI", "PROC_BAD_MAC",
    "PROC_REPLAYED_SN", "PROC_SN_OUT_OF_WINDOW", "PROC_TRUNCATED",
    "PROC_FUTURE_SN", "PROC_WRONG_KEYSTATE",
    /* D2: saved bytes and receive-counter boundaries; D3: independent transmitter counter */
    "PROC_SAVED", "PROC_SN_WINDOW_EDGE", "PROC_SN_ZERO", "PROC_SN_MAX", "PROC_SN_PREVIOUS",
    "APPLY_TX_VALID",
    /* D8: the mapper's own mint, one symbol per named key id (rule in the header comment) */
    "PROC_VALID_KEY_A", "PROC_VALID_KEY_B",
    /* D9: the AEAD data plane, one mutated AEAD property each (AUTOSDLS_DP=aead) */
    "PROC_CT_BITFLIP", "PROC_IV_CHANGED", "PROC_IV_REUSED",
    /* D4 / D5: malformed frames, one named property each (rule in the header comment) */
    "PROC_FL_ZERO", "PROC_FL_SHORT", "PROC_FL_LONG", "PROC_FL_MAX", "PROC_LEN_MIN_MINUS_1",
    "PROC_HDR_ONLY", "APPLY_FL_ZERO", "APPLY_FL_SHORT", "APPLY_FL_LONG", "APPLY_FL_MAX",
    "APPLY_LEN_MIN_MINUS_1", "APPLY_HDR_ONLY", "APPLY_OVERSIZE",
    /* E0 / E1: malformed EP fields, one named property each (rule in the header comment) */
    "OTAR_LEN_ZERO(KEY_A)", "OTAR_LEN_LONG(KEY_A)", "OTAR_LEN_MAX(KEY_A)",
    "ACTIVATE_KEY_LEN_ZERO(KEY_A)", "ACTIVATE_KEY_LEN_SHORT(KEY_A)",
    "ACTIVATE_KEY_LEN_LONG(KEY_A)", "ACTIVATE_KEY_LEN_MAX(KEY_A)",
    "DEACTIVATE_KEY_LEN_ZERO(KEY_A)", "DEACTIVATE_KEY_LEN_SHORT(KEY_A)",
    "DEACTIVATE_KEY_LEN_LONG(KEY_A)", "DEACTIVATE_KEY_LEN_MAX(KEY_A)",
    "DESTROY_KEY_LEN_ZERO(KEY_A)", "DESTROY_KEY_LEN_SHORT(KEY_A)",
    "DESTROY_KEY_LEN_LONG(KEY_A)", "DESTROY_KEY_LEN_MAX(KEY_A)",
    "REKEY_SA_LEN_ZERO(SPI_1,KEY_A)", "REKEY_SA_LEN_SHORT(SPI_1,KEY_A)",
    "REKEY_SA_LEN_LONG(SPI_1,KEY_A)", "REKEY_SA_LEN_MAX(SPI_1,KEY_A)",
    "PING_LEN_LONG", "PING_LEN_MAX",
    "ACTIVATE_KEY_LIST_EMPTY(KEY_A)", "ACTIVATE_KEY_LIST_FULL(KEY_A)",
    "DEACTIVATE_KEY_LIST_EMPTY(KEY_A)", "DEACTIVATE_KEY_LIST_FULL(KEY_A)",
    "DESTROY_KEY_LIST_EMPTY(KEY_A)", "DESTROY_KEY_LIST_FULL(KEY_A)",
};
/* Only expressible on the authenticated carrier (SPI_MIN = 0 is then not the carrier). */
static const char *CAPS_AUTH[] = {
    "START_SA_BADMAC(SPI_1)", "REKEY_SA_BADMAC(SPI_1,KEY_A)", "START_SA_STALEARSN(SPI_1)",
    "START_SA_FUTUREARSN(SPI_1)", "PING_BADMAC", "START_SA_EDGEARSN(SPI_1)",
    "CREATE_SA(SPI_MIN)", "REKEY_SA(SPI_MIN,KEY_A)", "START_SA(SPI_MIN)", "STOP_SA(SPI_MIN)",
    "EXPIRE_SA(SPI_MIN)", "DELETE_SA(SPI_MIN)", "SET_ARSN(SPI_MIN)", "SET_ARSNW(SPI_MIN)",
};
/* Only expressible on the clear carrier (SPI_MAX = 63 is then not the carrier). */
static const char *CAPS_CLEAR[] = {
    "CREATE_SA(SPI_MAX)", "REKEY_SA(SPI_MAX,KEY_A)", "START_SA(SPI_MAX)", "STOP_SA(SPI_MAX)",
    "EXPIRE_SA(SPI_MAX)", "DELETE_SA(SPI_MAX)", "SET_ARSN(SPI_MAX)", "SET_ARSNW(SPI_MAX)",
};
/* Only expressible where the channel has an FECF / segment header (AUTOSDLS_PROFILE=afl). */
static const char *CAPS_AFL[] = {
    "PROC_BAD_FECF", "PROC_NO_FECF", "PROC_BAD_MAPID",
};

static int reset_reinit;     /* AUTOSDLS_RESET=reinit */
static int reset_total;      /* AUTOSDLS_RESET_TOTAL=1: RESET also clears the SUT's sdls_frame */
static int carrier_auth;     /* AUTOSDLS_CARRIER=auth */
static int enforce_sa_state; /* AUTOSDLS_SA_STATE=enforce */
static int native_dialect;   /* AUTOSDLS_EP_DIALECT=native: CryptoLib <= 1.3.1 PID swap */
static int afl_profile;      /* AUTOSDLS_PROFILE=afl: FECF + segment header on every channel */
static int create_mirror;    /* AUTOSDLS_CREATE_SA=mirror: Create SA re-declares SPI_1's own shape */
static int data_frame;       /* AUTOSDLS_FRAME: SUL_FRAME_TC or SUL_FRAME_TM */
static int frame_aos;        /* AUTOSDLS_FRAME=aos: no data plane offered */
static int dp_aead_mode;     /* AUTOSDLS_DP=aead: SPI_1 reshaped to AES-256-GCM (catalogue D9) */

/* Data-plane symbols: everything data_plane_step handles. */
static int is_data_plane(const char *base)
{
    return strncmp(base, "PROC_", 5) == 0 || strncmp(base, "APPLY_", 6) == 0 || strcmp(base, "CAPTURE_FRAME") == 0;
}

/* The data-plane symbols that name a TC-only field (frame-length field, segment header) or the TC
 * channel layout: D4/D5 and the afl-profile ones. Not offered on tm (alphabet.txt "FRAME TYPE").
 * D8 joins them for now: its rule is pinned to the TC AAD, the TM mint is future work. So does
 * D9: the mapper's GCM mint (dp_aead.c) pins the same TC layout and AAD rule. */
static const char *TC_ONLY[] = {
    "PROC_FL_ZERO", "PROC_FL_SHORT", "PROC_FL_LONG", "PROC_FL_MAX", "PROC_LEN_MIN_MINUS_1", "PROC_HDR_ONLY",
    "APPLY_FL_ZERO", "APPLY_FL_SHORT", "APPLY_FL_LONG", "APPLY_FL_MAX", "APPLY_LEN_MIN_MINUS_1", "APPLY_HDR_ONLY",
    "APPLY_OVERSIZE", "PROC_BAD_FECF", "PROC_NO_FECF", "PROC_BAD_MAPID",
    "PROC_VALID_KEY_A", "PROC_VALID_KEY_B",
    "PROC_CT_BITFLIP", "PROC_IV_CHANGED", "PROC_IV_REUSED",
};

/* Sequence-number probes: they mutate a field the SA declares only under AUTOSDLS_DP=mac
 * (shsnf 2). An AEAD SA has no SN field: its freshness contract is the IV window, which is
 * what D9's PROC_IV_* family probes instead. */
static const char *DP_MAC_ONLY[] = {
    "PROC_REPLAYED_SN", "PROC_SN_OUT_OF_WINDOW", "PROC_FUTURE_SN",
    "PROC_SN_WINDOW_EDGE", "PROC_SN_ZERO", "PROC_SN_MAX", "PROC_SN_PREVIOUS",
};

/* The AEAD-property probes of D9: the frame they mutate exists only under AUTOSDLS_DP=aead. */
static const char *DP_AEAD_ONLY[] = {
    "PROC_CT_BITFLIP", "PROC_IV_CHANGED", "PROC_IV_REUSED",
};

/* Whether this run's frame type / protection shape offers `sym` (CAPS and STEP agree on it).
 * aos offers no data plane at all; the DP shape filter applies on tc and tm alike; TC_ONLY
 * applies on tm only (tc offers every data-plane symbol its shape allows). */
static int offered(const char *sym)
{
    if (frame_aos)
        return !is_data_plane(sym);
    if (dp_aead_mode)
    {
        for (size_t i = 0; i < sizeof DP_MAC_ONLY / sizeof DP_MAC_ONLY[0]; i++)
            if (strcmp(sym, DP_MAC_ONLY[i]) == 0)
                return 0;
    }
    else
    {
        for (size_t i = 0; i < sizeof DP_AEAD_ONLY / sizeof DP_AEAD_ONLY[0]; i++)
            if (strcmp(sym, DP_AEAD_ONLY[i]) == 0)
                return 0;
    }
    if (data_frame == SUL_FRAME_TC)
        return 1;
    for (size_t i = 0; i < sizeof TC_ONLY / sizeof TC_ONLY[0]; i++)
        if (strcmp(sym, TC_ONLY[i]) == 0)
            return 0;
    return 1;
}

/* The channel layout of every frame this run builds; main() sets it from afl_profile. MAP ID 0 =
 * TYPE_TC, the value the SAs' gvcid_blk.mapid is bound with (PROC_BAD_MAPID probes one past it). */
static ep_tc_layout g_tc_layout;

/* SA-management PID as the SUT expects it: spec values, or 1.3.1's swapped Rekey/Set ARSNW. */
static int sa_pid(int pid)
{
    if (!native_dialect)
        return pid;
    if (pid == EP_PID_REKEY_SA)
        return EP_PID_SET_ARSNW;
    if (pid == EP_PID_SET_ARSNW)
        return EP_PID_REKEY_SA;
    return pid;
}

/*
 * CryptoLib printf()s diagnostics ("Parsed GVCID: 3", MAPID dumps...) to stdout, which would
 * corrupt the line protocol. The protocol channel is therefore a private dup of the original
 * stdout taken at startup, after which fd 1 is pointed at stderr so everything CryptoLib
 * prints becomes diagnostics (PROTOCOL.md §1: stderr is never parsed).
 */
static FILE *proto;

static void claim_stdout(void)
{
    int fd = dup(STDOUT_FILENO);
    if (fd < 0 || dup2(STDERR_FILENO, STDOUT_FILENO) < 0 || (proto = fdopen(fd, "w")) == NULL)
    {
        perror("cannot claim stdout for the protocol channel");
        exit(1);
    }
}

static void respond(const char *line)
{
    fputs(line, proto);
    fputc('\n', proto);
    fflush(proto);
}

/* "REKEY_SA(SPI_1,KEY_A)" -> base "REKEY_SA", params ["SPI_1","KEY_A"]. Returns param count or -1. */
static int parse_symbol(const char *sym, char *base, size_t base_cap, char params[][32], int max_params)
{
    const char *open = strchr(sym, '(');
    size_t blen = open ? (size_t)(open - sym) : strlen(sym);
    if (blen == 0 || blen >= base_cap)
        return -1;
    memcpy(base, sym, blen);
    base[blen] = '\0';
    if (!open)
        return 0;
    const char *close = strrchr(sym, ')');
    if (!close || close < open)
        return -1;
    int n = 0;
    const char *p = open + 1;
    while (p < close && n < max_params)
    {
        const char *comma = memchr(p, ',', (size_t)(close - p));
        const char *end = comma ? comma : close;
        size_t len = (size_t)(end - p);
        if (len == 0 || len >= 32)
            return -1;
        memcpy(params[n], p, len);
        params[n][len] = '\0';
        n++;
        p = end + 1;
    }
    return n;
}

/* Managed parameters for Create SA.
 * prototype (default): the AALpy prototype's _CREATE_SA_PARAMS - encryption + authentication,
 *   12-byte IV, no sequence-number field, cipher suites 0, no authentication bit mask. That is not
 *   SPI_1's configured shape (sul_shim.c shape_auth_only), so after CREATE_SA(SPI_1) the data
 *   plane cannot mint for the SA and every PROC_* symbol delivers an unset-MAC frame.
 * mirror (AUTOSDLS_CREATE_SA=mirror, 2026-10-16): the configured shape as the operator would
 *   declare it: CMAC-AES256 with no IV and a 2-byte SN/ARSN = 1, or authenticated
 *   AES-256-GCM with a 12-byte IV and no SN/ARSN when AUTOSDLS_DP=aead; both have a
 *   16-byte MAC, window DATA_ARSNW, and an all-ones mask of 96 bytes. The configured
 *   mask is ABM_SIZE (1786) bytes, more than a Create SA PDU in a 256-byte frame can carry, so
 *   the mirror mask is large enough for the authenticated prefix: the whole MAC-only frame
 *   (payload <= 64 + 20 bytes of SPI, SN and MAC = 84), or the AEAD header through the IV.
 *   Its 96 bytes keep both shapes inside the 128-byte directive buffers. Unsound for D4/D5,
 *   whose frames may be longer. Whatever the SUT makes of these fields is its behaviour, not the harness's. */
static int create_sa_payload(uint8_t *out, size_t cap)
{
    static const uint8_t zero = 0x00, iv[12] = {0}, window = 0x05;
    if (create_mirror)
        return ep_create_sa_mirror_payload(dp_aead_mode, out, cap);
    ep_create_sa_params p = {
        .encryption_service = 1, .authentication_service = 1,
        .iv_field_len = 12, .sn_field_len = 0, .pl_field_len = 0, .mac_field_len = 16,
        .encryption_cipher_suite = &zero, .encryption_cipher_suite_len = 1,
        .iv = iv, .iv_len = 12,
        .authentication_cipher_suite = &zero, .authentication_cipher_suite_len = 1,
        .authentication_bit_mask = NULL, .authentication_bit_mask_len = 0,
        .arsn = NULL, .arsn_len = 0,
        .arsn_window = &window, .arsn_window_len = 1,
    };
    return ep_create_sa_payload(&p, out, cap);
}

/* --- transport ------------------------------------------------------------------------- */

typedef enum { CARRIER_VALID = 0, CARRIER_BADMAC, CARRIER_STALEARSN, CARRIER_FUTUREARSN, CARRIER_EDGEARSN } carrier_variant;

/* A TC frame on the run's layout (ep_build.h: any FECF is written as a zero placeholder). */
static int tc_frame(const uint8_t *body, size_t n, uint16_t scid, uint8_t vcid, uint8_t *out, size_t cap)
{
    return ep_tc_frame(&g_tc_layout, body, n, scid, vcid, 0, out, cap);
}

/* Fill a harness-built frame's FECF placeholder: CryptoLib compares Crypto_Calc_FECF over the frame
 * minus the trailer with the last two bytes. ApplySecurity inputs skip this - the library computes
 * its own over the encrypted frame. */
static void fill_fecf(uint8_t *frame, int flen)
{
    if (g_tc_layout.fecf)
    {
        uint16_t f = sul_calc_fecf(frame, flen - 2);
        frame[flen - 2] = (uint8_t)(f >> 8);
        frame[flen - 1] = (uint8_t)(f & 0xFF);
    }
}

/* Offset of the last MAC byte of a secured frame: the MAC is the last field before any FECF
 * trailer, so under the afl profile frame[flen-1] is the FECF, not the MAC (the FECF check
 * runs before MAC verification, so flipping it would answer INVALID_FECF, not a MAC error).
 * MAC-mutation symbols flip this byte and then recompute the FECF: the field they name is the
 * MAC, every other integrity field stays valid. */
static size_t data_trailer_len(void); /* data plane section below */

static size_t last_mac_byte(int flen)
{
    return (size_t)flen - 1 - data_trailer_len();
}

/* Send one EP PDU over the run's carrier. Returns CryptoLib's status. */
static int32_t send_pdu(const uint8_t *pdu, int plen, carrier_variant v)
{
    uint8_t frame[256], plain[256];
    if (!carrier_auth)
    {
        if (v != CARRIER_VALID)
            return -1; /* unreachable: not in CAPS */
        uint8_t body[2 + SUL_MAX_FRAME_SIZE]; /* E1 LIST_FULL fills the frame */
        body[0] = (uint8_t)(CLEAR_CARRIER_SPI >> 8);
        body[1] = (uint8_t)(CLEAR_CARRIER_SPI & 0xFF);
        if (plen > 0)
            memcpy(body + 2, pdu, (size_t)plen);
        int flen = plen + 2 <= (int)sizeof body ? tc_frame(body, (size_t)plen + 2, MANAGED_SCID, EP_VCID, frame, sizeof frame) : -1;
        if (flen < 0)
            return -1;
        fill_fecf(frame, flen); /* harness-built: no ApplySecurity on this path to create the FECF */
        return sul_send_frame(frame, flen);
    }
    int n = tc_frame(pdu, (size_t)plen, MANAGED_SCID, EP_VCID, plain, sizeof plain);
    if (n < 0)
        return -1;
    uint16_t last = sul_carrier_arsn();
    uint16_t sn   = (uint16_t)(last + 1);
    if (v == CARRIER_STALEARSN)
        sn = last;                                   /* the last accepted number, replayed */
    else if (v == CARRIER_FUTUREARSN)
        sn = (uint16_t)(last + SUL_CARRIER_ARSNW + 1); /* just past the window */
    else if (v == CARRIER_EDGEARSN)
        sn = (uint16_t)(last + SUL_CARRIER_ARSNW);     /* the last value inside the window */
    int32_t flen = sul_mint_auth_frame(plain, n, sn, frame, sizeof frame);
    if (flen < 0)
        return flen;
    if (v == CARRIER_BADMAC)
    {
        ep_flip_byte(frame, last_mac_byte((int)flen));
        fill_fecf(frame, (int)flen);
    }
    return sul_send_frame(frame, flen);
}

/* --- data plane (batch D) ---------------------------------------------------------------- */

#define DATA_FRAME_CAP   256
#define DATA_MAC_LEN     16                       /* sa[14].stmacf_len: MAC bytes under mac, GCM tag under aead */
#define DATA_SN_OFF      (DATA_HDR_LEN + 2)       /* SPI, then the 2-byte transmitted ARSN */
#define DATA_IV_LEN      SUL_IV_LEN               /* aead: the 12-byte IV slot, same offset as the SN */
#define DATA_FUTURE_JUMP 4096                     /* PROC_FUTURE_SN: "far in the future" */

/* The security header the SA's shape declares: SPI + SN (mac) or SPI + IV (aead). */
static size_t data_sec_len(void)
{
    return 2 + (dp_aead_mode ? DATA_IV_LEN : 2);
}

/* User data of the protected frame. Must not start 0x19 0x80 (CryptoLib's EP APID) or
 * ProcessSecurity would parse it as an SDLS command packet after accepting it. */
static const uint8_t DATA_PAYLOAD[8] = {0xC0, 0xFF, 0xEE, 0x01, 0x02, 0x03, 0x04, 0x05};

/* Bytes before the security header of a data-plane frame: TC primary + [segment header], or the TM
 * primary header. */
static size_t data_hdr_len(void)
{
    return data_frame == SUL_FRAME_TM ? EP_TM_PRIMARY_HDR_LEN : ep_tc_hdr_len(&g_tc_layout);
}
#define DATA_HDR_LEN data_hdr_len()

/* Bytes after the MAC: the TC FECF under the afl profile; none on the TM data channels. */
static size_t data_trailer_len(void)
{
    return data_frame == SUL_FRAME_TM ? 0 : ep_tc_trailer_len(&g_tc_layout);
}

/* fill_fecf for a data-plane frame (TM data channels have no FECF). */
static void data_fill_fecf(uint8_t *frame, int flen)
{
    if (data_frame != SUL_FRAME_TM)
        fill_fecf(frame, flen);
}

/* A TM data-plane frame of the fixed managed length: header, then `body` (SPI | SN | data), the rest
 * of the data field and the MAC slot zero. */
static int tm_data_frame(uint16_t spi, uint16_t sn, uint16_t scid, uint8_t vcid, uint8_t *out, size_t cap)
{
    uint8_t body[2 + 2 + sizeof DATA_PAYLOAD];
    body[0] = (uint8_t)(spi >> 8);
    body[1] = (uint8_t)(spi & 0xFF);
    body[2] = (uint8_t)(sn >> 8);
    body[3] = (uint8_t)(sn & 0xFF);
    memcpy(body + 4, DATA_PAYLOAD, sizeof DATA_PAYLOAD);
    return ep_tm_frame(body, sizeof body, scid, vcid, SUL_TM_FRAME_LEN, out, cap);
}

static uint8_t g_applied[DATA_FRAME_CAP]; /* last successful apply output, until PROC_VALID consumes it */
static int     g_applied_len = 0;
static int     g_applied_key_id = -1;
static uint8_t g_applied_key[64];
static int     g_applied_key_len = 0;
static uint8_t g_saved[DATA_FRAME_CAP];
static int     g_saved_len = 0;
static uint8_t g_captured[DATA_FRAME_CAP];
static int     g_captured_len = 0;
static uint16_t g_tx_sn = 2; /* receiver starts at 1; only RESET resets the sender */

/* The unprotected TC frame ApplySecurity is given: primary header on a channel + user data. Under
 * the afl profile it carries the segment header and the FECF placeholder the library fills in.
 * On tm: the full-length frame with zeroed SPI / SN slots, the data where the security header ends
 * and a zero MAC slot (TM ApplySecurity writes the security fields in place). */
static int data_plain(uint16_t scid, uint8_t vcid, uint8_t *out, size_t cap)
{
    if (data_frame == SUL_FRAME_TM)
        return tm_data_frame(0, 0, scid, vcid, out, cap);
    return tc_frame(DATA_PAYLOAD, sizeof DATA_PAYLOAD, scid, vcid, out, cap);
}

/* Mint the SPI_1 frame with sequence number sn. Frame length, or ApplySecurity's status. */
static int32_t mint_data_as(uint16_t sn, int sender_view, uint8_t *out, size_t cap)
{
    uint8_t plain[DATA_FRAME_CAP];
    int n = data_plain(SUL_DATA_SCID, SUL_DATA_VCID, plain, sizeof plain);
    if (n < 0)
        return -1;
    return sul_mint_data_frame(plain, n, sn, sender_view, out, cap);
}

static int32_t mint_data(uint16_t sn, uint8_t *out, size_t cap)
{
    return mint_data_as(sn, 0, out, cap);
}

/* The layout ApplySecurity would produce for SPI_1 (header, SPI, ARSN or IV, data, MAC) with the
 * MAC left unset: what ProcessSecurity is fed when the SUT itself will not mint (SA not
 * Operational, key not Active, no authentication mask), so that it answers with its own reason
 * instead of a REFUSED. Under aead the unset trailer is a zero GCM tag and the IV slot is zero
 * bytes: whichever reason the SUT gives for refusing it is its own. */
static int template_data(uint16_t sn, uint8_t *out, size_t cap)
{
    if (data_frame == SUL_FRAME_TM)
        return tm_data_frame(TARGET_SPI, sn, SUL_DATA_SCID, SUL_DATA_VCID, out, cap);
    if (dp_aead_mode)
    {
        uint8_t body[2 + DATA_IV_LEN + sizeof DATA_PAYLOAD + DATA_MAC_LEN];
        body[0] = (uint8_t)(TARGET_SPI >> 8);
        body[1] = (uint8_t)(TARGET_SPI & 0xFF);
        memset(body + 2, 0, DATA_IV_LEN); /* IV zeros: the tag is unset, the IV value cannot matter */
        memcpy(body + 2 + DATA_IV_LEN, DATA_PAYLOAD, sizeof DATA_PAYLOAD);
        memset(body + 2 + DATA_IV_LEN + sizeof DATA_PAYLOAD, 0, DATA_MAC_LEN);
        int flen = tc_frame(body, sizeof body, SUL_DATA_SCID, SUL_DATA_VCID, out, cap);
        if (flen > 0)
            data_fill_fecf(out, flen);
        return flen;
    }
    uint8_t body[2 + 2 + sizeof DATA_PAYLOAD + DATA_MAC_LEN];
    body[0] = (uint8_t)(TARGET_SPI >> 8);
    body[1] = (uint8_t)(TARGET_SPI & 0xFF);
    body[2] = (uint8_t)(sn >> 8);
    body[3] = (uint8_t)(sn & 0xFF);
    memcpy(body + 4, DATA_PAYLOAD, sizeof DATA_PAYLOAD);
    memset(body + 4 + sizeof DATA_PAYLOAD, 0, DATA_MAC_LEN);
    int flen = tc_frame(body, sizeof body, SUL_DATA_SCID, SUL_DATA_VCID, out, cap);
    if (flen > 0)
        data_fill_fecf(out, flen); /* harness-built frame: the FECF is ours to compute, the MAC stays unset */
    return flen;
}

typedef enum { SN_NEXT, SN_REPLAY, SN_PAST_WINDOW, SN_FAR, SN_EDGE, SN_ZERO, SN_MAX, SN_PREVIOUS } sn_variant;

static uint16_t data_sn(sn_variant v)
{
    uint16_t last = sul_sa_arsn(TARGET_SPI);
    switch (v)
    {
        case SN_EDGE:        return (uint16_t)(last + sul_sa_arsnw(TARGET_SPI));
        case SN_ZERO:        return 0;
        case SN_MAX:         return UINT16_MAX;
        case SN_PREVIOUS:    return (uint16_t)(last - 1);
        case SN_REPLAY:      return last;                                          /* the last accepted number */
        case SN_PAST_WINDOW: return (uint16_t)(last + sul_sa_arsnw(TARGET_SPI) + 1); /* just past the window */
        case SN_FAR:         return (uint16_t)(last + DATA_FUTURE_JUMP);
        default:             return (uint16_t)(last + 1);
    }
}

/* A frame ProcessSecurity can be handed: minted with sn, else the unset-MAC template. On tm it is
 * minted from the sender's side (header comment, Frame type). */
static int minted_or_template(uint16_t sn, uint8_t *out, size_t cap)
{
    int32_t flen = mint_data_as(sn, data_frame == SUL_FRAME_TM, out, cap);
    return flen > 0 ? (int)flen : template_data(sn, out, cap);
}

/* Whether the receiver would still accept sequence number sn on SPI_1: inside (last, last + window]
 * in 16-bit arithmetic, the window CryptoLib's ProcessSecurity applies. */
static int sn_fresh(uint16_t sn)
{
    uint16_t ahead = (uint16_t)(sn - sul_sa_arsn(TARGET_SPI));
    return ahead >= 1 && ahead <= sul_sa_arsnw(TARGET_SPI);
}

/* D4/D5 structural minima (the header comment's M): every header and trailer the SA/channel
 * declares, empty data. Receive: the secured frame ProcessSecurity parses (SPI_1: SPI 2 + the
 * SN 2 of the mac shape or the IV 12 of the aead shape, then the 16-byte MAC/tag). Transmit:
 * the plaintext ApplySecurity is given (headers + FECF only; the security header is inserted,
 * not delivered). */
static size_t data_min_frame(void)
{
    return ep_tc_hdr_len(&g_tc_layout) + data_sec_len() + DATA_MAC_LEN + ep_tc_trailer_len(&g_tc_layout);
}

static size_t plain_min_frame(void)
{
    return ep_tc_hdr_len(&g_tc_layout) + ep_tc_trailer_len(&g_tc_layout);
}

static int applied_key_matches(void)
{
    uint8_t key[sizeof g_applied_key];
    int id = sul_sa_auth_key_id(TARGET_SPI);
    if (id < 0 || id != g_applied_key_id || g_applied_key_len <= 0)
        return 0;
    int len = sul_key_value((uint16_t)id, key, sizeof key);
    return len == g_applied_key_len && memcmp(key, g_applied_key, (size_t)len) == 0;
}

/* The valid frame the mutations start from: the last applied one while it is unconsumed AND still
 * fresh for the receiver and authenticated with its current key, else a freshly minted one. PROC_SAVED delivers the applied bytes without
 * consuming them and the D2 boundary probes move the receiver ARSN, so an unconsumed applied frame
 * can already be a replay; reusing it would break PROC_VALID's contract (never a replay) and turn
 * DP-0 into a false positive. Under aead there is no sequence number to check: the frame is
 * minted and the stored IV synced to one-behind it (sul_iv_lag), the receiver-side equivalent of
 * a fresh SN; the caller's mutation decides whether the sync stays honest. */
static int valid_frame(uint8_t *out, size_t cap)
{
    if (!dp_aead_mode)
    {
        if ((size_t)g_applied_len > DATA_SN_OFF + 1 && (size_t)g_applied_len <= cap
            && applied_key_matches()
            && sn_fresh((uint16_t)((g_applied[DATA_SN_OFF] << 8) | g_applied[DATA_SN_OFF + 1])))
        {
            memcpy(out, g_applied, (size_t)g_applied_len);
            return g_applied_len;
        }
        return minted_or_template(data_sn(SN_NEXT), out, cap);
    }
    int32_t r = mint_data_as(data_sn(SN_NEXT), data_frame == SUL_FRAME_TM, out, cap);
    if (r <= 0)
        return template_data(data_sn(SN_NEXT), out, cap); /* no sync: the SUT answers its own reason */
    if (r > (int32_t)(DATA_SN_OFF + DATA_IV_LEN))
        sul_iv_lag(TARGET_SPI, out, (size_t)DATA_SN_OFF);
    return (int)r;
}

/* D8 (rule dated 2026-11-04, header comment): the mapper's own mint for the per-key symbols.
 * The SPI_1 layout with a fresh SN, the MAC computed by dp_mac.c under the named key id's
 * current ring material: which key actually protects the traffic is then the SUT's answer to
 * give, not the mint's. Never consumes g_applied (that frame is the SUT's mint under akid).
 * Under aead the mint is dp_aead.c GCM: IV one-past the stored value (in-window by
 * construction), AAD the frame prefix through the IV, ciphertext the payload, tag appended
 * (crypto_tc.c:430-478), then the same sul_iv_lag sync valid_frame does. */
static int keyed_valid_frame(uint16_t key_id, uint8_t *out, size_t cap)
{
    int flen = template_data(data_sn(SN_NEXT), out, cap);
    if (flen <= 0)
        return flen;
    uint8_t key[64];
    if (sul_key_value(key_id, key, sizeof key) != 32)
        return flen; /* no ring entry: the unset-MAC frame, the SUT answers its own reason */
    if (dp_aead_mode)
    {
        uint8_t iv[DATA_IV_LEN];
        if (sul_sa_iv_copy(TARGET_SPI, iv, sizeof iv) != DATA_IV_LEN)
            return flen; /* no stored IV to be in window against: deliver the unset frame */
        int k = DATA_IV_LEN - 1; /* stored IV + 1, big-endian */
        do
        {
            if (iv[k] != 0xFF)
            {
                iv[k]++;
                break;
            }
            iv[k] = 0;
        } while (--k >= 0);
        memcpy(out + DATA_SN_OFF, iv, DATA_IV_LEN);
        size_t aad_len = (size_t)DATA_SN_OFF + DATA_IV_LEN; /* the frame prefix through the IV */
        size_t pt_off  = aad_len, pt_len = sizeof DATA_PAYLOAD;
        uint8_t tag[DATA_MAC_LEN];
        if (dp_gcm_aes(key, 32, iv, sizeof iv, out, aad_len, out + pt_off, pt_len,
                       out + pt_off, tag, sizeof tag) != 0)
            return flen; /* mint failed: same unset-trailer delivery, never a REFUSED */
        memcpy(out + pt_off + pt_len, tag, sizeof tag);
        data_fill_fecf(out, flen); /* the tag is ours, so the FECF is recomputed over it */
        sul_iv_lag(TARGET_SPI, out, (size_t)DATA_SN_OFF);
        return flen;
    }
    size_t aad_len = (size_t)flen - data_trailer_len() - DATA_MAC_LEN;
    uint8_t mac[DATA_MAC_LEN];
    if (dp_cmac_aes(key, 32, out, aad_len, mac, sizeof mac) != 0)
        return flen; /* mint failed: same unset-MAC delivery, never a REFUSED */
    memcpy(out + aad_len, mac, sizeof mac);
    data_fill_fecf(out, flen); /* the MAC is ours, so the FECF is recomputed over it */
    return flen;
}

/* Returns 1 with *code set when `base` is a data-plane symbol, 0 otherwise. Never refuses. */
static int data_plane_step(const char *base, int32_t *code)
{
    uint8_t frame[DATA_FRAME_CAP];
    int     flen;
    if (strcmp(base, "CAPTURE_FRAME") == 0)
    {
        g_captured_len = g_saved_len;
        memcpy(g_captured, g_saved, (size_t)g_captured_len);
        *code = g_captured_len > 0 ? 0 : STATUS_NO_FRAME;
        return 1;
    }
    if (strcmp(base, "PROC_CAPTURED") == 0)
    {
        memcpy(frame, g_captured, (size_t)g_captured_len);
        *code = g_captured_len > 0 ? sul_data_process_frame(frame, g_captured_len) : STATUS_NO_FRAME;
        return 1;
    }
    if (strcmp(base, "APPLY_VALID") == 0 || strcmp(base, "APPLY_TX_VALID") == 0)
    {
        int32_t r;
        if (strcmp(base, "APPLY_TX_VALID") == 0)
        {
            uint8_t plain[DATA_FRAME_CAP];
            int n = data_plain(SUL_DATA_SCID, SUL_DATA_VCID, plain, sizeof plain);
            r = n < 0 ? -1 : sul_transmit_frame(plain, n, &g_tx_sn, frame, sizeof frame);
        }
        else
            r = mint_data(data_sn(SN_NEXT), frame, sizeof frame);
        if (r > 0)
        {
            memcpy(g_applied, frame, (size_t)r);
            g_applied_len = (int)r;
            g_applied_key_id = sul_sa_auth_key_id(TARGET_SPI);
            g_applied_key_len = g_applied_key_id < 0 ? -1
                : sul_key_value((uint16_t)g_applied_key_id, g_applied_key, sizeof g_applied_key);
            memcpy(g_saved, frame, (size_t)r);
            g_saved_len = (int)r;
            *code = 0;
        }
        else
            *code = r;
        return 1;
    }
    if (strcmp(base, "APPLY_NO_ACTIVE_SA") == 0)
    {
        uint8_t plain[DATA_FRAME_CAP];
        int n = data_plain(SUL_NOSA_SCID, SUL_NOSA_VCID, plain, sizeof plain);
        int32_t r = n < 0 ? -1 : sul_data_apply_frame(plain, n, frame, sizeof frame);
        *code = r > 0 ? 0 : r;
        return 1;
    }
    /* --- D5: the valid plaintext of data_plain(), one named property mutated (R1/R2 + oversize) --- */
    if (strcmp(base, "APPLY_FL_ZERO") == 0 || strcmp(base, "APPLY_FL_SHORT") == 0 ||
        strcmp(base, "APPLY_FL_LONG") == 0 || strcmp(base, "APPLY_FL_MAX") == 0 ||
        strcmp(base, "APPLY_LEN_MIN_MINUS_1") == 0 || strcmp(base, "APPLY_HDR_ONLY") == 0)
    {
        uint8_t plain[DATA_FRAME_CAP];
        int n = data_plain(SUL_DATA_SCID, SUL_DATA_VCID, plain, sizeof plain);
        if (n > 0)
        {
            size_t m = plain_min_frame();
            if (strcmp(base, "APPLY_FL_ZERO") == 0)
                ep_tc_set_fl_field(plain, 0); /* F = 1 */
            else if (strcmp(base, "APPLY_FL_SHORT") == 0)
                ep_tc_set_fl_field(plain, (unsigned)m - 2); /* F = M - 1 */
            else if (strcmp(base, "APPLY_FL_LONG") == 0)
                ep_tc_set_fl_field(plain, (unsigned)n); /* F = N + 1 */
            else if (strcmp(base, "APPLY_FL_MAX") == 0)
                ep_tc_set_fl_field(plain, 1023); /* F = 1024, the field's maximum */
            else if (strcmp(base, "APPLY_LEN_MIN_MINUS_1") == 0)
            {
                n = (int)m - 1; /* fewer bytes than the structure declares, F consistent */
                ep_tc_set_fl_field(plain, (unsigned)m - 2);
            }
            else /* APPLY_HDR_ONLY */
            {
                n = EP_TC_PRIMARY_HDR_LEN;
                ep_tc_set_fl_field(plain, EP_TC_PRIMARY_HDR_LEN - 1);
            }
        }
        int32_t r = n > 0 ? sul_apply_frame(plain, n, frame, sizeof frame) : -1;
        *code = r > 0 ? 0 : r;
        return 1;
    }
    if (strcmp(base, "APPLY_OVERSIZE") == 0)
    {
        /* N + security overhead (SPI 2 + ARSN 2 + MAC 16: everything ApplySecurity inserts) =
         * max frame size + 1, one past the bound the transmit side adds. Crypto_TC_Frame_Validation
         * rejects it before any output exists. Fill is not 0x19 0x80: no EP PDU inside. */
        uint8_t fill[DATA_FRAME_CAP], plain[DATA_FRAME_CAP];
        size_t want = (size_t)(SUL_MAX_FRAME_SIZE + 1) - (2 + 2 + DATA_MAC_LEN) - plain_min_frame();
        memset(fill, 0xEE, want);
        int n = tc_frame(fill, want, SUL_DATA_SCID, SUL_DATA_VCID, plain, sizeof plain);
        int32_t r = n > 0 ? sul_apply_frame(plain, n, frame, sizeof frame) : -1;
        *code = r > 0 ? 0 : r;
        return 1;
    }
    if (strcmp(base, "PROC_SAVED") == 0)
    {
        /* ProcessSecurity may modify its input; each delivery gets identical original bytes. */
        memcpy(frame, g_saved, (size_t)g_saved_len);
        *code = g_saved_len > 0 ? sul_data_process_frame(frame, g_saved_len) : STATUS_NO_FRAME;
        return 1;
    }
    if (strcmp(base, "PROC_VALID") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        g_applied_len = 0; /* consumed: the next PROC_VALID is a fresh frame, not a replay */
    }
    else if (strcmp(base, "PROC_VALID_KEY_A") == 0)
        flen = keyed_valid_frame(KEY_A_ID, frame, sizeof frame);
    else if (strcmp(base, "PROC_VALID_KEY_B") == 0)
        flen = keyed_valid_frame(KEY_B_ID, frame, sizeof frame);
    else if (strcmp(base, "PROC_BAD_MAC") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            ep_flip_byte(frame, last_mac_byte(flen)); /* last MAC byte, before any FECF */
            data_fill_fecf(frame, flen);              /* names the MAC, so the FECF is recomputed */
        }
    }
    else if (strcmp(base, "PROC_BAD_SPI") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            /* 60000 = 0xEA60: its low byte (96) is past the table too, so CryptoLib 1.3.1's TM path,
             * which reads the SPI into a uint8_t, still sees an unbound SPI, not SPI_1 */
            frame[DATA_HDR_LEN]     = (uint8_t)(UNBOUND_SPI >> 8);
            frame[DATA_HDR_LEN + 1] = (uint8_t)(UNBOUND_SPI & 0xFF);
        }
    }
    else if (strcmp(base, "PROC_WRONG_KEYSTATE") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            frame[DATA_HDR_LEN]     = (uint8_t)(SUL_WRONGKEY_SPI >> 8);
            frame[DATA_HDR_LEN + 1] = (uint8_t)(SUL_WRONGKEY_SPI & 0xFF);
        }
    }
    else if (strcmp(base, "PROC_TRUNCATED") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            flen = (int)DATA_SN_OFF + (dp_aead_mode ? DATA_IV_LEN : 2); /* header + security header (SN or IV), no data, no trailer */
            if (data_frame != SUL_FRAME_TM)
                ep_tc_set_frame_len(frame, (size_t)flen); /* TM has no frame-length field */
        }
    }
    /* --- D4: the valid frame of valid_frame(), one named property mutated (R1/R2/R3/R4).
     * The last three are in CAPS only under AUTOSDLS_PROFILE=afl (the channel then has an
     * FECF / segment header); FL-only mutations keep the carried FECF, truncations drop it. --- */
    else if (strcmp(base, "PROC_FL_ZERO") == 0 || strcmp(base, "PROC_FL_SHORT") == 0 ||
             strcmp(base, "PROC_FL_LONG") == 0 || strcmp(base, "PROC_FL_MAX") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            size_t m = data_min_frame();
            if (strcmp(base, "PROC_FL_ZERO") == 0)
                ep_tc_set_fl_field(frame, 0); /* F = 1 */
            else if (strcmp(base, "PROC_FL_SHORT") == 0)
                ep_tc_set_fl_field(frame, (unsigned)m - 2); /* F = M - 1 */
            else if (strcmp(base, "PROC_FL_LONG") == 0)
                ep_tc_set_fl_field(frame, (unsigned)flen); /* F = N + 1 */
            else
                ep_tc_set_fl_field(frame, 1023); /* F = 1024, the field's maximum */
        }
    }
    else if (strcmp(base, "PROC_LEN_MIN_MINUS_1") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            flen = (int)data_min_frame() - 1; /* fewer bytes than the structure declares */
            ep_tc_set_frame_len(frame, (size_t)flen);
        }
    }
    else if (strcmp(base, "PROC_HDR_ONLY") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            flen = EP_TC_PRIMARY_HDR_LEN;
            ep_tc_set_frame_len(frame, (size_t)flen);
        }
    }
    else if (strcmp(base, "PROC_BAD_FECF") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
            ep_flip_byte(frame, (size_t)flen - 1); /* last FECF byte: the trailer itself is the mutation */
    }
    else if (strcmp(base, "PROC_NO_FECF") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            flen -= 2; /* trailer absent, N and F both reduced by 2 */
            ep_tc_set_frame_len(frame, (size_t)flen);
        }
    }
    else if (strcmp(base, "PROC_BAD_MAPID") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > 0)
        {
            frame[EP_TC_PRIMARY_HDR_LEN] = (uint8_t)(0xC0 | 1); /* MAP ID 1: nothing claims it */
            fill_fecf(frame, flen); /* the named field changed, so every other integrity field is recomputed */
        }
    }
    else if (strcmp(base, "PROC_SN_WINDOW_EDGE") == 0)
        flen = minted_or_template(data_sn(SN_EDGE), frame, sizeof frame);
    else if (strcmp(base, "PROC_SN_ZERO") == 0)
        flen = minted_or_template(data_sn(SN_ZERO), frame, sizeof frame);
    else if (strcmp(base, "PROC_SN_MAX") == 0)
        flen = minted_or_template(data_sn(SN_MAX), frame, sizeof frame);
    else if (strcmp(base, "PROC_SN_PREVIOUS") == 0)
        flen = minted_or_template(data_sn(SN_PREVIOUS), frame, sizeof frame);
    else if (strcmp(base, "PROC_REPLAYED_SN") == 0)
        flen = minted_or_template(data_sn(SN_REPLAY), frame, sizeof frame);
    else if (strcmp(base, "PROC_SN_OUT_OF_WINDOW") == 0)
        flen = minted_or_template(data_sn(SN_PAST_WINDOW), frame, sizeof frame);
    else if (strcmp(base, "PROC_FUTURE_SN") == 0)
        flen = minted_or_template(data_sn(SN_FAR), frame, sizeof frame);
    /* --- D9: the valid frame of valid_frame() under aead, one AEAD property mutated each
     * (rule dated 2026-11-06, header comment). valid_frame has already synced the stored IV
     * one-behind the frame, so the verdicts name exactly one property. --- */
    else if (strcmp(base, "PROC_CT_BITFLIP") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > (int)(DATA_SN_OFF + DATA_IV_LEN + 1))
        {
            ep_flip_byte(frame, (size_t)DATA_SN_OFF + DATA_IV_LEN); /* first ciphertext byte */
            data_fill_fecf(frame, flen); /* named the ciphertext, so every other integrity field is recomputed */
        }
    }
    else if (strcmp(base, "PROC_IV_CHANGED") == 0)
    {
        flen = valid_frame(frame, sizeof frame);
        if (flen > (int)(DATA_SN_OFF + DATA_IV_LEN))
        {
            ep_flip_byte(frame, (size_t)DATA_SN_OFF); /* one IV byte, tag and fields intact */
            data_fill_fecf(frame, flen);
            /* the IV moved, so the freshness sync follows it (the contract is IV integrity, not replay) */
            sul_iv_lag(TARGET_SPI, frame, (size_t)DATA_SN_OFF);
        }
    }
    else if (strcmp(base, "PROC_IV_REUSED") == 0)
    {
        /* The nonce-reuse probe: a DISTINCT frame minted by the mapper (dp_aead.c) under the
         * same key and the very IV the receiver stores, delivered WITHOUT sync: the window is
         * the only thing that can refuse it, which is the question being asked. Key = the SA's
         * current ekid material (the ring id the receiver honours is what D8 asks about). */
        uint16_t ekid = sul_sa_enc_key_id(TARGET_SPI);
        uint8_t key[64], iv[DATA_IV_LEN];
        flen = 0;
        if (sul_key_value(ekid, key, sizeof key) == 32
            && sul_sa_iv_copy(TARGET_SPI, iv, sizeof iv) == DATA_IV_LEN)
        {
            flen = template_data(0, frame, sizeof frame);
            if (flen > (int)(DATA_SN_OFF + DATA_IV_LEN + (int)sizeof DATA_PAYLOAD))
            {
                memcpy(frame + DATA_SN_OFF, iv, DATA_IV_LEN); /* IV = the stored one, exactly */
                size_t aad_len = (size_t)DATA_SN_OFF + DATA_IV_LEN;
                uint8_t tag[DATA_MAC_LEN], pt[sizeof DATA_PAYLOAD];
                memcpy(pt, frame + aad_len, sizeof pt);
                /* distinct plaintext: NOT the payload valid_frame just used */
                for (size_t i = 0; i < sizeof pt; i++)
                    pt[i] ^= 0xA5;
                if (dp_gcm_aes(key, 32, iv, sizeof iv, frame, aad_len, pt, sizeof pt,
                               frame + aad_len, tag, sizeof tag) == 0)
                {
                    memcpy(frame + aad_len + sizeof pt, tag, sizeof tag);
                    data_fill_fecf(frame, flen);
                }
                else
                    flen = 0; /* mint failed: no frame, the SUT answers nothing (never a REFUSED) */
            }
            else
                flen = 0;
        }
        else
            flen = 0; /* no stored IV / no ring entry: nothing to reuse, deliver nothing */
    }
    else
        return 0;
    *code = flen > 0 ? sul_data_process_frame(frame, flen) : -1;
    return 1;
}

/* --- concretization -------------------------------------------------------------------- */

/* Build one SA-management directive PDU. `val` (A5) is the explicit ARSN / window value of a
 * Set ARSN / Set ARSN Window; NULL keeps the prototype's zero-padded data field. Returns its
 * length or -1. */
static int build_sa_directive(int pid, uint16_t spi, uint16_t key_id, const uint8_t *val, size_t val_len,
                              uint8_t *out, size_t cap)
{
    uint8_t payload[128]; /* Create SA under AUTOSDLS_CREATE_SA=mirror carries a 96-byte mask */
    int plen = 0;
    if (pid == EP_PID_CREATE_SA)
    {
        plen = create_sa_payload(payload, sizeof payload);
    }
    else if ((pid == EP_PID_SET_ARSN || pid == EP_PID_SET_ARSNW) && val != NULL)
    {
        if (val_len > sizeof payload)
            return -1;
        memcpy(payload, val, val_len); /* sa_setARSN reads arsn_len bytes, sa_setARSNW one byte, after the SPI */
        plen = (int)val_len;
    }
    else if (pid == EP_PID_REKEY_SA)
    {
        /* sa_rekey reads the new encryption key id from data[2..3] (after the SPI) */
        payload[0] = (uint8_t)(key_id >> 8);
        payload[1] = (uint8_t)(key_id & 0xFF);
        plen       = 2;
    }
    if (plen < 0)
        return -1;
    /* Create SA's data field is sized exactly; the simple directives keep the padded width. */
    size_t data_len = pid == EP_PID_CREATE_SA ? 0 : EP_DEFAULT_SA_DATA_LEN;
    /* payload by the logical directive, header PID in the SUT's dialect */
    return ep_sa_mgmt((uint8_t)sa_pid(pid), spi, payload, (size_t)plen, EP_LEN_UNIT, data_len, out, cap);
}

/* Build a valid OTAR of KEY_A under the master key. Returns the PDU length or -1. */
static int build_otar(uint16_t key_id, uint8_t fill, uint8_t *out, size_t cap)
{
    static const uint8_t iv[EP_OTAR_IV_LEN] = {0}; /* fixed: determinism over hygiene */
    uint8_t block[2 + EP_OTAR_KEY_LEN], ct[2 + EP_OTAR_KEY_LEN], tag[EP_OTAR_TAG_LEN];
    block[0] = (uint8_t)(key_id >> 8);
    block[1] = (uint8_t)(key_id & 0xFF);
    memset(block + 2, fill, EP_OTAR_KEY_LEN);
    if (sul_aead_encrypt(MASTER_KEY_ID, iv, block, sizeof block, ct, tag) != 0)
        return -1;
    return ep_otar(MASTER_KEY_ID, iv, ct, sizeof ct, tag, EP_LEN_UNIT, out, cap);
}

/* A5 value bindings: the bytes that follow the SPI in a Set ARSN / Set ARSN Window data field. */
static const uint8_t ARSN_MAX_BYTES[SPI_1_ARSN_LEN] = {0xFF, 0xFF};
static const uint8_t ARSNW_ONE_BYTE[1]              = {1};
static const uint8_t ARSNW_MAX_BYTE[1]              = {0xFF};

typedef struct {
    uint16_t       spi, key;
    const uint8_t *val;     /* A5: explicit Set ARSN / Set ARSN Window value, or NULL */
    size_t         val_len;
} binding;

static int bind_params(char params[][32], int n, binding *b, const char **reason)
{
    for (int i = 0; i < n; i++)
    {
        const char *p = params[i];
        if (strcmp(p, "SPI_1") == 0)               b->spi = TARGET_SPI;
        else if (strcmp(p, "SPI_UNBOUND") == 0)    b->spi = UNBOUND_SPI;
        else if (strcmp(p, "SPI_CTRL") == 0)       { *reason = "reserved carrier SPI (self-destructive)"; return 0; }
        else if (strcmp(p, "SPI_MIN") == 0)
        {
            if (!carrier_auth) { *reason = "SPI_MIN is the clear carrier (self-destructive)"; return 0; }
            b->spi = SPI_MIN_ID;
        }
        else if (strcmp(p, "SPI_MAX") == 0)
        {
            if (carrier_auth) { *reason = "SPI_MAX is the authenticated carrier (self-destructive)"; return 0; }
            b->spi = SPI_MAX_ID;
        }
        else if (strcmp(p, "SPI_OOB") == 0)        b->spi = SPI_OOB_ID;
        else if (strcmp(p, "SPI_MAX16") == 0)      b->spi = SPI_MAX16_ID;
        else if (strcmp(p, "KEY_A") == 0)          b->key = KEY_A_ID;
        else if (strcmp(p, "KEY_B") == 0)          b->key = KEY_B_ID;
        else if (strcmp(p, "KEY_UNKNOWN") == 0)    b->key = KEY_UNKNOWN_ID;
        else if (strcmp(p, "KEY_MASTER_MAX") == 0) b->key = KEY_MASTER_MAX_ID;
        else if (strcmp(p, "KEY_RING_MAX") == 0)   b->key = KEY_RING_MAX_ID;
        else if (strcmp(p, "KEY_RING_OOB") == 0)   b->key = KEY_RING_OOB_ID;
        else if (strcmp(p, "ARSN_MAX") == 0)       { b->val = ARSN_MAX_BYTES; b->val_len = sizeof ARSN_MAX_BYTES; }
        else if (strcmp(p, "ARSNW_ONE") == 0)      { b->val = ARSNW_ONE_BYTE; b->val_len = 1; }
        else if (strcmp(p, "ARSNW_MAX") == 0)      { b->val = ARSNW_MAX_BYTE; b->val_len = 1; }
        else                                       { *reason = "binding not implemented"; return 0; }
    }
    return 1;
}

/* E0 / E1 (header comment): the field mutation a symbol's suffix names, applied to the valid PDU
 * of the subject left in base. */
typedef enum { EPF_NONE, EPF_LEN_ZERO, EPF_LEN_SHORT, EPF_LEN_LONG, EPF_LEN_MAX, EPF_LIST_EMPTY, EPF_LIST_FULL } ep_field_mutation;

/* Strip an E0/E1 suffix off base ("ACTIVATE_KEY_LEN_ZERO" -> "ACTIVATE_KEY", EPF_LEN_ZERO). */
static ep_field_mutation strip_field_mutation(char *base)
{
    static const struct { const char *suffix; ep_field_mutation m; } t[] = {
        {"_LEN_ZERO", EPF_LEN_ZERO}, {"_LEN_SHORT", EPF_LEN_SHORT}, {"_LEN_LONG", EPF_LEN_LONG},
        {"_LEN_MAX", EPF_LEN_MAX}, {"_LIST_EMPTY", EPF_LIST_EMPTY}, {"_LIST_FULL", EPF_LIST_FULL},
    };
    size_t blen = strlen(base);
    for (size_t i = 0; i < sizeof t / sizeof t[0]; i++)
    {
        size_t slen = strlen(t[i].suffix);
        if (blen > slen && strcmp(base + blen - slen, t[i].suffix) == 0)
        {
            base[blen - slen] = '\0';
            return t[i].m;
        }
    }
    return EPF_NONE;
}

/* The authenticated carrier's SN and MAC (sul_shim.c shape_auth_only: 2-byte ARSN, CMAC/16). */
#define CARRIER_SN_LEN  2
#define CARRIER_MAC_LEN 16

/* The longest EP PDU the run's carrier frame can hold within SUL_MAX_FRAME_SIZE. */
static size_t ep_pdu_capacity(void)
{
    size_t overhead = ep_tc_hdr_len(&g_tc_layout) + 2 /* SPI */ + ep_tc_trailer_len(&g_tc_layout);
    if (carrier_auth)
        overhead += CARRIER_SN_LEN + CARRIER_MAC_LEN;
    return SUL_MAX_FRAME_SIZE - overhead;
}

/* E1: a key-list directive with `count` copies of key_id, length field consistent. */
static int build_key_list(uint8_t pid, uint16_t key_id, size_t count, uint8_t *out, size_t cap)
{
    uint8_t data[SUL_MAX_FRAME_SIZE];
    if (2 * count > sizeof data)
        return -1;
    for (size_t i = 0; i < count; i++)
    {
        data[2 * i]     = (uint8_t)(key_id >> 8);
        data[2 * i + 1] = (uint8_t)(key_id & 0xFF);
    }
    return ep_tlv(EP_SG_KEY_MGMT, pid, data, 2 * count, ep_len_value(2 * count, EP_LEN_UNIT), out, cap);
}

/* Returns 1 with *code set for STATUS, 0 with *reason set for REFUSED. */
static int do_step(const char *sym, int32_t *code, const char **reason)
{
    char base[64], params[4][32];
    uint8_t pdu[SUL_MAX_FRAME_SIZE];
    int n = parse_symbol(sym, base, sizeof base, params, 4);
    if (n < 0)
    {
        *reason = "unparseable symbol";
        return 0;
    }
    ep_field_mutation fm = strip_field_mutation(base);
    binding b = {TARGET_SPI, KEY_A_ID, NULL, 0};
    if (!bind_params(params, n, &b, reason))
        return 0;
    uint16_t spi = b.spi, key = b.key;

    carrier_variant cv = CARRIER_VALID;
    int plen = -1;

    /* --- E0 / E1: only the subjects the rule names --- */
    if (fm != EPF_NONE)
    {
        int keylist = ep_key_mgmt_pid(base) >= 0 && strcmp(base, "OTAR") != 0 &&
                      strcmp(base, "KEY_VERIFY") != 0 && strcmp(base, "KEY_INVENTORY") != 0;
        int e0 = keylist || strcmp(base, "OTAR") == 0 || strcmp(base, "REKEY_SA") == 0 || strcmp(base, "PING") == 0;
        if ((fm == EPF_LIST_EMPTY || fm == EPF_LIST_FULL) ? !keylist : !e0)
        {
            *reason = "symbol not implemented by this adapter";
            return 0;
        }
        if (keylist && (fm == EPF_LIST_EMPTY || fm == EPF_LIST_FULL))
        {
            size_t count = fm == EPF_LIST_EMPTY ? 0 : (ep_pdu_capacity() - EP_HDR_LEN) / 2;
            plen = build_key_list((uint8_t)ep_key_mgmt_pid(base), key, count, pdu, sizeof pdu);
            if (plen < 0)
            {
                *reason = "harness could not build the PDU";
                return 0;
            }
            *code = send_pdu(pdu, plen, cv);
            return 1;
        }
    }

    /* --- D: data plane on SPI_1, on the run's frame type --- */
    if (fm == EPF_NONE && n == 0 && !offered(base))
    {
        *reason = "not offered on this frame type (AUTOSDLS_FRAME)";
        return 0;
    }
    if (fm == EPF_NONE && n == 0 && data_plane_step(base, code))
        return 1;

    /* --- A2: carrier-frame variants of START_SA / REKEY_SA / PING --- */
    else if (strcmp(base, "START_SA_BADMAC") == 0 || strcmp(base, "START_SA_STALEARSN") == 0 ||
        strcmp(base, "START_SA_FUTUREARSN") == 0 || strcmp(base, "START_SA_EDGEARSN") == 0 ||
        strcmp(base, "REKEY_SA_BADMAC") == 0 || strcmp(base, "PING_BADMAC") == 0)
    {
        if (!carrier_auth)
        {
            *reason = "needs the authenticated carrier (AUTOSDLS_CARRIER=auth)";
            return 0;
        }
        cv = strstr(base, "STALEARSN") ? CARRIER_STALEARSN : strstr(base, "FUTUREARSN") ? CARRIER_FUTUREARSN
           : strstr(base, "EDGEARSN") ? CARRIER_EDGEARSN : CARRIER_BADMAC;
        if (strncmp(base, "PING", 4) == 0)
            plen = ep_mc(EP_PID_PING, EP_LEN_UNIT, pdu, sizeof pdu);
        else
            plen = build_sa_directive(strncmp(base, "REKEY", 5) == 0 ? EP_PID_REKEY_SA : EP_PID_START_SA, spi, key, NULL, 0, pdu, sizeof pdu);
    }
    /* --- A3: malformed / undefined PDUs, all on the START_SA(SPI_1) bytes --- */
    else if (strcmp(base, "START_SA_TRUNC") == 0)
    {
        plen = build_sa_directive(EP_PID_START_SA, spi, key, NULL, 0, pdu, sizeof pdu);
        if (plen > 0)
            plen = EP_HDR_LEN + 2; /* header still claims the full data field; only the SPI is there */
    }
    else if (strcmp(base, "START_SA_LENBYTES") == 0)
    {
        plen = build_sa_directive(EP_PID_START_SA, spi, key, NULL, 0, pdu, sizeof pdu);
        if (plen > 0)
            ep_set_len_field(pdu, ep_len_value((size_t)(plen - EP_HDR_LEN), EP_LEN_WRONG)); /* the other unit: bytes where bits are expected */
    }
    else if (strcmp(base, "START_SA_LENMISMATCH") == 0)
    {
        plen = build_sa_directive(EP_PID_START_SA, spi, key, NULL, 0, pdu, sizeof pdu);
        if (plen > 0)
            ep_set_len_field(pdu, ep_len_value(2 * (size_t)(plen - EP_HDR_LEN), EP_LEN_UNIT)); /* claims twice the data */
    }
    else if (strcmp(base, "START_SA_ZEROLEN") == 0)
    {
        plen = ep_tlv(EP_SG_SA_MGMT, EP_PID_START_SA, NULL, 0, 0, pdu, sizeof pdu);
    }
    else if (strcmp(base, "EP_UNDEFINED_PID") == 0 || strcmp(base, "EP_WRONG_SG") == 0)
    {
        uint8_t start[128];
        int slen = build_sa_directive(EP_PID_START_SA, spi, key, NULL, 0, start, sizeof start);
        if (slen > 0)
        {
            size_t dlen = (size_t)(slen - EP_HDR_LEN);
            if (base[3] == 'U') /* valid SA-mgmt header, PID assigned to nothing in table 5-1 */
                plen = ep_tlv(EP_SG_SA_MGMT, EP_PID_UNASSIGNED, start + EP_HDR_LEN, dlen, ep_len_value(dlen, EP_LEN_UNIT), pdu, sizeof pdu);
            else                /* Start SA's PID under the M&C service group (a_pid_collision) */
                plen = ep_tlv(EP_SG_MC, EP_PID_START_SA, start + EP_HDR_LEN, dlen, ep_len_value(dlen, EP_LEN_UNIT), pdu, sizeof pdu);
        }
    }
    else if (strcmp(base, "EP_UNDEFINED_PID_MC") == 0)
    {
        plen = ep_tlv(EP_SG_MC, EP_PID_UNASSIGNED, NULL, 0, 0, pdu, sizeof pdu);
    }
    /* --- B1: OTAR mutants --- */
    else if (strcmp(base, "OTAR_BADMAC") == 0)
    {
        plen = build_otar(key, 0x5A, pdu, sizeof pdu);
        if (plen > 0)
            ep_flip_byte(pdu, (size_t)plen - 1); /* last byte of the inner GCM tag */
    }
    else if (strcmp(base, "OTAR_BADTLV") == 0)
    {
        plen = build_otar(key, 0x5A, pdu, sizeof pdu);
        if (plen > 0)
            ep_set_len_field(pdu, ep_len_value((size_t)(plen - EP_HDR_LEN) - 1, EP_LEN_UNIT)); /* one byte short */
    }
    /* --- B0: key lifecycle --- */
    else if (strcmp(base, "OTAR") == 0 || strcmp(base, "OTAR_ALT") == 0)
    {
        plen = build_otar(key, strcmp(base, "OTAR_ALT") == 0 ? 0xA6 : 0x5A, pdu, sizeof pdu);
    }
    else if (ep_key_mgmt_pid(base) >= 0)
    {
        plen = ep_key_mgmt((uint8_t)ep_key_mgmt_pid(base), &key, 1, EP_LEN_UNIT, pdu, sizeof pdu);
    }
    /* --- C0: monitoring & control --- */
    else if (ep_mc_pid(base) >= 0)
    {
        plen = ep_mc((uint8_t)ep_mc_pid(base), EP_LEN_UNIT, pdu, sizeof pdu);
    }
    /* --- A0 / A1: SA management --- */
    else if (ep_sa_mgmt_pid(base) >= 0)
    {
        plen = build_sa_directive(ep_sa_mgmt_pid(base), spi, key, b.val, b.val_len, pdu, sizeof pdu);
    }
    else
    {
        *reason = "symbol not implemented by this adapter";
        return 0;
    }

    if (plen < 0)
    {
        *reason = "harness could not build the PDU";
        return 0;
    }
    if (fm != EPF_NONE) /* E0: the length field only; the delivered data stays the valid PDU's */
    {
        size_t d = (size_t)plen - EP_HDR_LEN;
        if ((fm == EPF_LEN_ZERO || fm == EPF_LEN_SHORT) && d == 0)
        {
            *reason = "no data field to shorten";
            return 0;
        }
        ep_set_len_field(pdu, fm == EPF_LEN_ZERO  ? 0
                            : fm == EPF_LEN_SHORT ? ep_len_value(d - 1, EP_LEN_UNIT)
                            : fm == EPF_LEN_LONG  ? ep_len_value(d + 1, EP_LEN_UNIT)
                                                  : 0xFFFF);
    }
    *code = send_pdu(pdu, plen, cv);
    return 1;
}

/* Total re-init, then the seed tweak the clear carrier needs once SA state is enforced. */
static int32_t reinit(void)
{
    int32_t st = sul_reinit();
    if (st == 0 && !carrier_auth)
        sul_sa_set_operational(CLEAR_CARRIER_SPI); /* pre-loaded Unkeyed; it is transport, not a subject */
    return st;
}

static int do_reset(void)
{
    g_applied_len = 0;
    g_saved_len = 0;
    g_captured_len = 0;
    g_tx_sn = 2;
    if (reset_reinit)
    {
        if (reinit() != 0)
            return -1;
    }
    else
    {
        /* OPERATIONAL --stop--> KEYED --expire--> UNKEYED; then DELETE/CREATE so a query that
         * ended in Null returns to the baseline too. Each step is a no-op when its guard fails. */
        uint8_t pdu[128];
        const int seq[] = {EP_PID_STOP_SA, EP_PID_EXPIRE_SA, EP_PID_DELETE_SA, EP_PID_CREATE_SA};
        for (size_t i = 0; i < sizeof seq / sizeof seq[0]; i++)
        {
            int plen = build_sa_directive(seq[i], TARGET_SPI, KEY_A_ID, NULL, 0, pdu, sizeof pdu);
            if (plen > 0)
                send_pdu(pdu, plen, CARRIER_VALID);
        }
        sul_clear_mc();
    }
    if (reset_total)
        sul_clear_sdls_frame(); /* the one SUT global the re-init path does not rebuild (header: Reset totality) */
    sul_carrier_set_arsn(1); /* never 0: Crypto_window accepts an all-zero ARSN unconditionally */
    return 0;
}

/* The authenticated carrier must round-trip before anything is learned on it: a misconfigured
 * SA would turn every symbol into AUTH_FAILED and the run into noise. */
static int carrier_self_check(void)
{
    uint8_t pdu[16];
    int plen = ep_mc(EP_PID_PING, EP_LEN_UNIT, pdu, sizeof pdu);
    int32_t ok = send_pdu(pdu, plen, CARRIER_VALID);
    int32_t bad = send_pdu(pdu, plen, CARRIER_BADMAC);
    int32_t stale = send_pdu(pdu, plen, CARRIER_STALEARSN);
    sul_carrier_set_arsn(1);
    if (ok != 0 || (bad != STATUS_MAC_VALIDATION_ERROR && bad != STATUS_AUTHENTICATION_ERROR) || stale == 0)
    {
        fprintf(stderr, "authenticated carrier self-check failed: valid=%d (%s) badmac=%d (%s) stale=%d (%s)\n",
                ok, sul_status_string(ok), bad, sul_status_string(bad), stale, sul_status_string(stale));
        return -1;
    }
    return 0;
}

/* The data plane must round-trip before anything is learned on it: drive SPI_1 to Operational over
 * the carrier, mint, process, corrupt, replay; then re-seed. A misconfigured SA 14 would turn every
 * PROC_* into the same rejection and the DP verdicts into noise.
 * Under aead the checks are: a library mint WITH the sul_iv_lag sync is accepted (wiring of the
 * window sync), a mapper GCM mint under KEY_A is accepted (wiring of dp_aead.c and its AAD rule),
 * and the same frame redelivered without sync is refused by the IV window (replay). The tag
 * verdict is deliberately NOT gated under aead: whether the SUT verifies the GCM tag on ingest is
 * a property of the SUT (the D9 symbols ask it), not of the harness wiring. */
static int dataplane_self_check(void)
{
    uint8_t pdu[128], frame[DATA_FRAME_CAP];
    int32_t rekey = -1, start = -1, apply = -1, proc = -1, bad = -1, replay = -1;
    int plen = build_sa_directive(EP_PID_REKEY_SA, TARGET_SPI, KEY_A_ID, NULL, 0, pdu, sizeof pdu);
    if (plen > 0)
        rekey = send_pdu(pdu, plen, CARRIER_VALID);
    plen = build_sa_directive(EP_PID_START_SA, TARGET_SPI, KEY_A_ID, NULL, 0, pdu, sizeof pdu);
    if (plen > 0)
        start = send_pdu(pdu, plen, CARRIER_VALID);
    int32_t flen = mint_data(data_sn(SN_NEXT), frame, sizeof frame);
    apply = flen > 0 ? 0 : flen;
    if (flen > 0)
    {
        if (dp_aead_mode)
        {
            sul_iv_lag(TARGET_SPI, frame, (size_t)DATA_SN_OFF);
            proc = sul_data_process_frame(frame, flen);
            /* the same frame again, stored IV NOT re-synced: the window must refuse it */
            bad  = -2; /* unused in the aead verdict below */
            replay = sul_data_process_frame(frame, flen);
            int32_t km = -1;
            uint8_t kframe[DATA_FRAME_CAP];
            int klen = keyed_valid_frame(KEY_A_ID, kframe, sizeof kframe);
            if (klen > 0)
            {
                km = sul_data_process_frame(kframe, klen);
            }
            else
            {
                km = STATUS_NO_FRAME;
            }
            int ok_aead = rekey == 0 && start == 0 && apply == 0 && proc == 0
                          && km == 0
                          && (replay == STATUS_ARSN_OUTSIDE_WINDOW || replay == STATUS_IV_OUTSIDE_WINDOW);
            if (!ok_aead)
                fprintf(stderr, "data-plane self-check (aead) failed: rekey=%d start=%d apply=%d (%s) "
                                "proc=%d (%s) keymint=%d (%s) replay=%d (%s)\n",
                        rekey, start, apply, sul_status_string(apply), proc, sul_status_string(proc),
                        km, sul_status_string(km), replay, sul_status_string(replay));
            return ok_aead && reinit() == 0 ? 0 : -1;
        }
        proc = sul_data_process_frame(frame, flen);
        ep_flip_byte(frame, last_mac_byte((int)flen));
        data_fill_fecf(frame, (int)flen);
        bad = sul_data_process_frame(frame, flen);
        int32_t r = mint_data(data_sn(SN_REPLAY), frame, sizeof frame);
        replay = r > 0 ? sul_data_process_frame(frame, r) : r;
    }
    int ok = rekey == 0 && start == 0 && apply == 0 && proc == 0 &&
             (bad == STATUS_MAC_VALIDATION_ERROR || bad == STATUS_AUTHENTICATION_ERROR) &&
             replay == STATUS_ARSN_OUTSIDE_WINDOW;
    if (!ok)
        fprintf(stderr, "data-plane self-check failed: rekey=%d start=%d apply=%d (%s) proc=%d (%s) badmac=%d (%s) replay=%d (%s)\n",
                rekey, start, apply, sul_status_string(apply), proc, sul_status_string(proc),
                bad, sul_status_string(bad), replay, sul_status_string(replay));
    return ok && reinit() == 0 ? 0 : -1;
}

int main(void)
{
    char line[1024], out[4096];

    claim_stdout();
    const char *policy = getenv("AUTOSDLS_RESET");
    reset_reinit = policy == NULL || strcmp(policy, "sequence") != 0;
    const char *total = getenv("AUTOSDLS_RESET_TOTAL");
    reset_total = total != NULL && strcmp(total, "1") == 0;
    const char *carrier = getenv("AUTOSDLS_CARRIER");
    carrier_auth = carrier == NULL || strcmp(carrier, "clear") != 0;
    const char *sa_state = getenv("AUTOSDLS_SA_STATE");
    enforce_sa_state = sa_state == NULL || strcmp(sa_state, "ignore") != 0;
    const char *dialect = getenv("AUTOSDLS_EP_DIALECT");
    native_dialect = dialect != NULL && strcmp(dialect, "native") == 0;
    const char *profile = getenv("AUTOSDLS_PROFILE");
    afl_profile = profile != NULL && strcmp(profile, "afl") == 0;
    const char *create = getenv("AUTOSDLS_CREATE_SA");
    create_mirror = create != NULL && strcmp(create, "mirror") == 0;
    const char *frame = getenv("AUTOSDLS_FRAME");
    if (frame != NULL && strcmp(frame, "tc") != 0 && strcmp(frame, "tm") != 0 && strcmp(frame, "aos") != 0)
    {
        fprintf(stderr, "AUTOSDLS_FRAME must be tc, tm or aos, not '%s'\n", frame);
        return 1;
    }
    data_frame = frame != NULL && strcmp(frame, "tm") == 0 ? SUL_FRAME_TM : SUL_FRAME_TC;
    frame_aos  = frame != NULL && strcmp(frame, "aos") == 0;
    const char *dp = getenv("AUTOSDLS_DP");
    if (dp != NULL && strcmp(dp, "mac") != 0 && strcmp(dp, "aead") != 0)
    {
        fprintf(stderr, "AUTOSDLS_DP must be mac or aead, not '%s'\n", dp);
        return 1;
    }
    dp_aead_mode = dp != NULL && strcmp(dp, "aead") == 0;
    if (dp_aead_mode && data_frame != SUL_FRAME_TC)
    {
        fprintf(stderr, "AUTOSDLS_DP=aead needs AUTOSDLS_FRAME=tc (the D9 mapper mint pins the TC "
                        "AAD rule, crypto_tc.c; the TM AEAD mint is future work)\n");
        return 1;
    }
    g_tc_layout.seg_hdr = afl_profile;
    g_tc_layout.map_id  = 0; /* TYPE_TC: what the SAs' gvcid_blk.mapid is bound with */
    g_tc_layout.fecf    = afl_profile;

    int32_t st = sul_init(enforce_sa_state, afl_profile, data_frame, dp_aead_mode);
    if (st != 0)
    {
        fprintf(stderr, "sul_init failed: %d %s\n", st, sul_status_string(st));
        return 1;
    }
    if (!carrier_auth)
        sul_sa_set_operational(CLEAR_CARRIER_SPI);
    if (sul_sg_sa_mgmt() != EP_SG_SA_MGMT)
    {
        fprintf(stderr, "Service Group mismatch: builder %#04x, CryptoLib %#04x\n",
                EP_SG_SA_MGMT, sul_sg_sa_mgmt());
        return 1;
    }
    if (carrier_auth && carrier_self_check() != 0)
        return 1;
    if (dataplane_self_check() != 0)
    {
#ifdef CRYPTOLIB_V131
        /* Pre-1.4 CryptoLib's data-plane lifecycle (sa_start's GVCID binding, the KEYED->OPERATIONAL
         * path) differs from 1.4+ and is itself under comparison, so a failed round-trip here is a
         * recorded observation, not a reason to abort: warn and continue. The EP carrier self-check
         * above still gates the extended-procedure surface. */
        fprintf(stderr, "[cryptolib harness] WARNING: data-plane self-check did not round-trip on "
                        "this pre-1.4 build (frame=%s); D-batch verdicts carry a caveat (see campaign notes)\n",
                data_frame == SUL_FRAME_TM ? "tm" : "tc");
#else
        return 1;
#endif
    }
    fprintf(stderr, "[cryptolib harness] carrier=%s reset=%s reset_total=%s sa_state=%s ep_dialect=%s profile=%s create_sa=%s frame=%s dp=%s\n", carrier_auth ? "auth" : "clear",
            reset_reinit ? "reinit" : "sequence", reset_total ? "on" : "off", enforce_sa_state ? "enforce" : "ignore", native_dialect ? "native" : "spec",
            afl_profile ? "afl" : "default", create_mirror ? "mirror" : "prototype",
            frame_aos ? "aos" : data_frame == SUL_FRAME_TM ? "tm" : "tc", dp_aead_mode ? "aead" : "mac");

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
            size_t n = (size_t)snprintf(out, sizeof out, "CAPS");
            for (size_t i = 0; i < sizeof CAPS / sizeof CAPS[0]; i++)
                if (offered(CAPS[i]))
                    n += (size_t)snprintf(out + n, sizeof out - n, " %s", CAPS[i]);
            if (carrier_auth)
                for (size_t i = 0; i < sizeof CAPS_AUTH / sizeof CAPS_AUTH[0]; i++)
                    n += (size_t)snprintf(out + n, sizeof out - n, " %s", CAPS_AUTH[i]);
            else
                for (size_t i = 0; i < sizeof CAPS_CLEAR / sizeof CAPS_CLEAR[0]; i++)
                    n += (size_t)snprintf(out + n, sizeof out - n, " %s", CAPS_CLEAR[i]);
            if (afl_profile)
                for (size_t i = 0; i < sizeof CAPS_AFL / sizeof CAPS_AFL[0]; i++)
                    if (offered(CAPS_AFL[i]))
                        n += (size_t)snprintf(out + n, sizeof out - n, " %s", CAPS_AFL[i]);
            respond(out);
        }
        else if (strcmp(cmd, "RESET") == 0)
        {
            respond(do_reset() == 0 ? "OK" : "FAIL CryptoLib re-init failed");
        }
        else if (strcmp(cmd, "STEP") == 0)
        {
            if (arg == NULL)
            {
                respond("ERROR STEP needs a symbol");
                continue;
            }
            int32_t code = 0;
            const char *reason = NULL;
            if (do_step(arg, &code, &reason))
                snprintf(out, sizeof out, "STATUS %d %s", code, code == STATUS_NO_FRAME ? "NO_FRAME" : sul_status_string(code));
            else
                snprintf(out, sizeof out, "REFUSED %s", reason);
            respond(out);
        }
        else if (strcmp(cmd, "OBSERVE") == 0)
        {
            int alarm, bad_sn, bad_mac, bad_sa;
            unsigned lspi, sn;
            sul_fsr(&alarm, &bad_sn, &bad_mac, &bad_sa, &lspi, &sn);
            /* The tail is the state observation of sound black-box checking (adapter.yaml state_readout):
             * SPI_1's authentication mask (0 once CREATE_SA rebuilt it), its window, whether its ARSN
             * is zero (Crypto_window's special case) and the harness's applied-frame slot.
             * D2/D3 depend on exact counters and saved bytes; the coarse state_readout is incomplete.
             * Exact counters below are diagnostics, not part of the readout closure: the M&C-log
             * fill (log_count into mc_log.blk[50], rs the library's broken Remaining Space) and
             * pkt_length, the ingest-buffer frame length key management bounds the key list by -
             * RESET-stable only under AUTOSDLS_RESET_TOTAL=1, which is exactly what it exposes. */
            int sa_key_id = sul_sa_enc_key_id(TARGET_SPI);
            snprintf(out, sizeof out, "FSR alarm=%d bad_sn=%d bad_mac=%d bad_sa=%d spi=%u sn=%u sa_state=%d key_a=%d"
                     " sa_abm=%d sa_arsnw=%u sa_arsn=%s applied=%d saved=%d tx_sn=%u rx_sn=%u"
                     " log_count=%d rs=%d pkt_length=%u sa_key_id=%d sa_key=%d captured=%d key_a_material=%d",
                     alarm, bad_sn, bad_mac, bad_sa, lspi, sn, sul_sa_state(TARGET_SPI), sul_key_state(KEY_A_ID),
                     sul_sa_abm_len(TARGET_SPI), sul_sa_arsnw(TARGET_SPI), sul_sa_arsn(TARGET_SPI) == 0 ? "0" : "+",
                     g_applied_len > 0, g_saved_len > 0, g_tx_sn, sul_sa_arsn(TARGET_SPI),
                     sul_log_count(), sul_log_rs(), sul_sdls_pkt_length(),
                     sa_key_id, sa_key_id < 0 ? -1 : sul_key_state((uint16_t)sa_key_id),
                     g_captured_len > 0, sul_key_material(KEY_A_ID));
            respond(out);
        }
        else if (strcmp(cmd, "QUIT") == 0)
        {
            respond("BYE");
            sul_shutdown();
            return 0;
        }
        else
        {
            respond("ERROR unknown request");
        }
    }
    sul_shutdown();
    return 0;
}
