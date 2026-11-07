/* Flat C ABI over NASA CryptoLib for the AutoSDLS harness. See sul_shim.c. */
#ifndef SUL_SHIM_H
#define SUL_SHIM_H

#include <stddef.h>
#include <stdint.h>

/* Configure + Crypto_Init, then configure the authenticated carrier SA (SUL_AUTH_CARRIER_SPI) and the
 * data-plane SAs (SUL_DATA_SPI, SUL_WRONGKEY_SPI). `enforce_sa_state` = ProcessSecurity checks that
 * the frame's SA is Operational (TC_IGNORE_SA_STATE_FALSE); 0 = the prototype's ignore-state config.
 * `afl_profile`: FECF created and checked and a segment header on every managed channel (the TC
 * configuration of nasa/CryptoLib PR #442's AFL++ harness); 0 = neither. `frame`: the frame type of
 * the data-plane channels (SUL_FRAME_TC / SUL_FRAME_TM); the EP carrier is TC in every case.
 * `dp_aead`: the data-plane SA's protection shape (main.c AUTOSDLS_DP, catalogue "DATA-PLANE
 * PROTECTION"): 0 = authentication-only (CMAC on akid), 1 = authenticated encryption (AES-256-GCM
 * on ekid, 12-byte IV in the security header, no sequence-number field: anti-replay is the IV
 * window). The carrier and the wrong-key SA stay authentication-only in both shapes. */
#define SUL_FRAME_TC 0
#define SUL_FRAME_TM 1
int32_t     sul_init(int enforce_sa_state, int afl_profile, int frame, int dp_aead);
int32_t     sul_shutdown(void);
#define SUL_MAX_FRAME_SIZE 256 /* managed max_frame_size of every channel */
/* Crypto_Shutdown + full re-configuration + Crypto_Init: the total reset. */
int32_t     sul_reinit(void);
/* Feed one TC frame through Crypto_TC_ProcessSecurity (EP dispatch happens inside). */
int32_t     sul_send_frame(const uint8_t *frame, int32_t len);
uint8_t     sul_sg_sa_mgmt(void);
/* CryptoLib's own FECF (CRC-16) over the first `len` bytes, the value ProcessSecurity compares. */
uint16_t    sul_calc_fecf(const uint8_t *frame, int32_t len);
const char *sul_status_string(int32_t code);
/* Frame Security Report fields (CCSDS 355.0-B-2 §4.4), read without perturbing state. */
void        sul_fsr(int *alarm, int *bad_sn, int *bad_mac, int *bad_sa, unsigned *last_spi, unsigned *sn);
/* M&C-log capacity diagnostics (see sul_shim.c): next-write index into mc_log.blk[50],
 * the log's Remaining Space, and the ingest buffer's frame length key management bounds the
 * key list by. */
int         sul_log_count(void);
int         sul_log_rs(void);
unsigned    sul_sdls_pkt_length(void);
/* SA state of one SPI (SA_NONE/UNKEYED/KEYED/OPERATIONAL) or -1 if the SPI is unknown. */
int         sul_sa_state(uint16_t spi);
/* Key state of one key id (PREACTIVE 0 / ACTIVE 1 / DEACTIVATED 2 / DESTROYED 3) or -1. */
int         sul_key_state(uint16_t key_id);
/* Classify known test material without exposing bytes: 1 = OTAR, 2 = OTAR_ALT, 0 = other. */
int         sul_key_material(uint16_t key_id);
/* Copy one key's current material (the bytes, not the fill class) into out: the byte count
 * (32 for every ring key), or -1 when the id has no entry. Readout for the D8 per-key mint:
 * the mapper reads what the ring holds, but never asks the SUT to protect anything. */
int         sul_key_value(uint16_t key_id, uint8_t *out, size_t cap);
/* The SA's encryption key id (0 = the unkeyed seed: no key named) or -1 if the SPI is unknown. */
int         sul_sa_enc_key_id(uint16_t spi);
/* Authentication key binding used to decide whether a held MAC frame is still current. */
int         sul_sa_auth_key_id(uint16_t spi);
/* Restore the FSR and the M&C log to what they were right after the first Crypto_Init
 * (CryptoLib globals that Crypto_Init itself does not reset). */
void        sul_clear_mc(void);
/* Zero the SUT's global TC ingest buffer (sdls_frame) - the one global Crypto_Shutdown/
 * Crypto_Init leave as the last processed frame set it; key management bounds the key list by
 * its hdr.pkt_length. Reset totality; the harness gates this behind AUTOSDLS_RESET_TOTAL. */
void        sul_clear_sdls_frame(void);
/* Force one SA to SA_OPERATIONAL (seed-image tweak: the clear carrier SA 0 is pre-loaded Unkeyed and
 * must be Operational once ProcessSecurity checks SA state). */
void        sul_sa_set_operational(uint16_t spi);
/* Stored ARSN (last accepted, big-endian over 2 bytes) / window of one SA; 0 if the SPI is unknown. */
uint16_t    sul_sa_arsn(uint16_t spi);
void        sul_sa_set_arsn(uint16_t spi, uint16_t sn);
unsigned    sul_sa_arsnw(uint16_t spi);
/* Authentication-mask length of one SA (0 = the SA cannot authenticate: NULL_ABM); -1 if unknown. */
int         sul_sa_abm_len(uint16_t spi);

/* --- authenticated carrier (SPI_MAX): frames minted by CryptoLib's own ApplySecurity ------- */
#define SUL_AUTH_CARRIER_SPI 63  /* NUM_SA - 1 == SPI_MAX, the second EP-valid carrier SPI */
#define SUL_CARRIER_ARSNW    5
/* Current ARSN of the authenticated carrier as the SUT stores it (last accepted). */
uint16_t    sul_carrier_arsn(void);
void        sul_carrier_set_arsn(uint16_t sn);
/*
 * Mint an authenticated carrier frame carrying `plain` (a TC frame WITHOUT security header:
 * 5-byte primary header + PDU) with sequence number `sn`, leaving the SUT's stored ARSN as it
 * was. Returns the frame length, or a negative CryptoLib status.
 */
int32_t     sul_mint_auth_frame(const uint8_t *plain, int32_t plain_len, uint16_t sn, uint8_t *out, size_t cap);

/* --- data plane (batch D): frames on SPI_1 minted by ApplySecurity, fed to ProcessSecurity --------- */
#define SUL_DATA_SPI      14   /* == TARGET_SPI (SPI_1): the SA whose lifecycle is learned */
#define SUL_WRONGKEY_SPI  62   /* Operational SA whose key (KEY_B, 132) is never Active: PROC_WRONG_KEYSTATE */
/* The channel START_SA(SPI_1) binds SA 14 to: the zero-padded GVCID list of the A0 Start SA PDU is
 * (tfvn 0, scid 0, vcid 0). ApplySecurity selects its SA by this GVCID. */
#define SUL_DATA_SCID     0
#define SUL_DATA_VCID     0
/* GVCID_1 of APPLY_NO_ACTIVE_SA: managed, never an SA on it (no pre-loaded SA shares three of its
 * fields, so CryptoLib reports NO_OPERATIONAL_SA rather than an INVALID_TFVN/SCID/VCID guess). */
#define SUL_NOSA_SCID     1
#define SUL_NOSA_VCID     1
/*
 * ApplySecurity on `plain` with SA `spi`'s stored ARSN forced to `sn` for the call and restored
 * afterwards (the SUT keeps its last ACCEPTED value: the harness plays the sender side). The SA is
 * chosen by CryptoLib from the frame's GVCID; the caller keeps that consistent with `spi`. Returns the
 * frame length or a negative status. sul_mint_auth_frame is this on the carrier.
 */
int32_t     sul_mint_frame(uint16_t spi, const uint8_t *plain, int32_t plain_len, uint16_t sn, uint8_t *out, size_t cap);
/* ApplySecurity with an independent sender counter; preserves the receiver counter and stores
 * the counter left by CryptoLib in *next_sn, including any advancement on failure. Authentication-only. */
int32_t     sul_transmit_frame(const uint8_t *plain, int32_t plain_len, uint16_t *next_sn, uint8_t *out, size_t cap);
/* Plain ApplySecurity (no counter forcing): length or negative status. */
int32_t     sul_apply_frame(const uint8_t *plain, int32_t plain_len, uint8_t *out, size_t cap);

/* --- data plane on the run's frame type (sul_init `frame`) ------------------------------------ */
/* TM channels are fixed length (no frame-length field): the managed max_frame_size of both data
 * channels under SUL_FRAME_TM. */
#define SUL_TM_FRAME_LEN SUL_MAX_FRAME_SIZE
/* TM ApplySecurity on a full-length plaintext (data already after the security header slot):
 * frame length or negative status. */
int32_t     sul_tm_apply_frame(const uint8_t *plain, int32_t plain_len, uint8_t *out, size_t cap);
/* TM ProcessSecurity on a received frame; the processed output is discarded. Status. */
int32_t     sul_tm_process_frame(const uint8_t *frame, int32_t len);
/* ApplySecurity / ProcessSecurity of the run's data-plane frame type. */
int32_t     sul_data_apply_frame(const uint8_t *plain, int32_t plain_len, uint8_t *out, size_t cap);
int32_t     sul_data_process_frame(const uint8_t *frame, int32_t len);
/* sul_mint_frame on SPI_1 through the data-plane frame type. `sender_view` = also run ApplySecurity
 * with SPI_1 forced Operational and bound to the data channel (both restored afterwards): the frame a legitimate sender whose SA is
 * running would emit, whatever state the receiver holds. Length or negative status. */
int32_t     sul_mint_data_frame(const uint8_t *plain, int32_t plain_len, uint16_t sn, int sender_view, uint8_t *out,
                                size_t cap);

/* AES-256-GCM (no AAD) with the key ring's key `key_id`, the way Crypto_Key_verify encrypts:
 * `n` bytes in -> `n` bytes out + 16-byte tag. Returns a CryptoLib status. */
int32_t     sul_aead_encrypt(uint16_t key_id, const uint8_t iv[12], const uint8_t *in, size_t n,
                             uint8_t *out, uint8_t tag[16]);

/* --- AEAD data plane (AUTOSDLS_DP=aead, catalogue D9) ---------------------------------------- */
#define SUL_IV_LEN 12 /* sa[14].iv_len in the AEAD shape */
/* Copy the SA's stored IV (SUL_IV_LEN bytes) into out; SUL_IV_LEN, or 0 if the SPI is unknown.
 * Readout for the D9 mints: the mapper reads what the receiver expects, never asks the SUT. */
int         sul_sa_iv_copy(uint16_t spi, uint8_t *out, size_t cap);
/*
 * Sync the SA's stored IV to one-behind the frame it is about to receive: copy the SUL_IV_LEN
 * bytes at frame[iv_off] into sa->iv, then decrement the big-endian value by one. Crypto_window
 * (crypto.c:280, v1.3.1 through v1.5.1) accepts only strictly newer values (stored+1 .. stored+
 * arsnw; the equal case is commented out upstream), so a minted frame whose IV equals the stored
 * value is refused -23 before its tag is ever checked. The symbols whose contract is freshness
 * (PROC_VALID, the D8 pair, PROC_IV_CHANGED) sync this way; the replay probes do not, so each
 * verdict isolates the property its name carries. Touches IV-window bookkeeping only.
 */
void        sul_iv_lag(uint16_t spi, const uint8_t *frame, size_t iv_off);

#endif
