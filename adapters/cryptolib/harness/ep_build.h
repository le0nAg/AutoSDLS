/*
 * ep_build - adapter-private builder of CCSDS 355.1-B-1 SDLS Extended Procedures command PDUs
 * and of the TC carrier frame the on-board Recipient ingests them in.
 *
 * This file belongs to the adapter (adapter-api/PROTOCOL.md §3: concretization is the
 * adapter's, the core never sees bytes). adapter-api/codec-c is the reference encoder for the
 * future core-side FRAME path and is deliberately NOT linked here; test_ep_build.c compiles it
 * as the golden reference so that the A0 bytes cannot drift from the ones the reproduction
 * gate was passed with.
 *
 * Layout (355.1-B-1 §5.3.2): one PDU = header byte (type 0 | UF 0 | SG<<4 | PID), a 16-bit
 * "EP Data Field Length", then the data field. The unit of the length field is the one thing
 * implementations disagree on (a_length_unit): CryptoLib >= 1.4 reads bits, <= 1.3.x bytes.
 */
#ifndef EP_BUILD_H
#define EP_BUILD_H

#include <stddef.h>
#include <stdint.h>

/* Service groups, table 5-1 (SA management is "01 or 10"; CryptoLib uses 01). */
#define EP_SG_KEY_MGMT 0x00
#define EP_SG_SA_MGMT  0x01
#define EP_SG_MC       0x03

/* Key management, table 5-1. */
#define EP_PID_OTAR             0x01
#define EP_PID_KEY_ACTIVATION   0x02
#define EP_PID_KEY_DEACTIVATION 0x03
#define EP_PID_KEY_VERIFICATION 0x04
#define EP_PID_KEY_DESTRUCTION  0x06
#define EP_PID_KEY_INVENTORY    0x07

/* SA management, table 5-1. */
#define EP_PID_CREATE_SA     0x01
#define EP_PID_DELETE_SA     0x04
#define EP_PID_SET_ARSNW     0x05
#define EP_PID_REKEY_SA      0x06
#define EP_PID_EXPIRE_SA     0x09
#define EP_PID_SET_ARSN      0x0A
#define EP_PID_START_SA      0x0B
#define EP_PID_STOP_SA       0x0E
#define EP_PID_SA_STATUS_REQ 0x0F
#define EP_PID_READ_ARSN     0x00

/* Monitoring & control, table 5-1. */
#define EP_PID_PING        0x01
#define EP_PID_LOG_STATUS  0x02
#define EP_PID_DUMP_LOG    0x03
#define EP_PID_ERASE_LOG   0x04
#define EP_PID_SELF_TEST   0x05
#define EP_PID_ALARM_RESET 0x07

/* A PID assigned in no service group of table 5-1 (used by EP_UNDEFINED_PID*). */
#define EP_PID_UNASSIGNED 0x0C

/* The padded data-field width the CryptoLib prototype always used for simple SA directives. */
#define EP_DEFAULT_SA_DATA_LEN 16

#define EP_HDR_LEN   3
#define EP_OTAR_IV_LEN  12
#define EP_OTAR_TAG_LEN 16
#define EP_OTAR_KEY_LEN 32

typedef enum { EP_LEN_BITS = 0, EP_LEN_BYTES = 1 } ep_len_unit;

/* Value of the length field for a data field of `data_bytes` in the given unit. */
unsigned ep_len_value(size_t data_bytes, ep_len_unit unit);

/*
 * Generic PDU: header, the 16-bit length field written verbatim (the caller chooses the unit,
 * or lies for the malformed variants), data. Returns the PDU length or -1 if out is too small.
 */
int ep_tlv(uint8_t sg, uint8_t pid, const uint8_t *data, size_t n, unsigned len_field,
           uint8_t *out, size_t out_cap);

/*
 * One SA-management command PDU: data = 16-bit target SPI + payload, right-padded with zeros
 * to data_len if data_len > 0. Byte-identical to the reference codec's
 * sdlsep_build_sa_mgmt_command (test_ep_build.c checks this).
 */
int ep_sa_mgmt(uint8_t pid, uint16_t target_spi, const uint8_t *payload, size_t payload_len,
               ep_len_unit unit, size_t data_len, uint8_t *out, size_t out_cap);

/* Managed parameters carried by Create SA after the SPI (355.1-B-1 fig 5-16). */
typedef struct {
    int encryption_service;
    int authentication_service;
    unsigned iv_field_len;   /* 6 bits */
    unsigned sn_field_len;   /* 6 bits */
    unsigned pl_field_len;   /* 2 bits */
    unsigned mac_field_len;  /* 8 bits */
    const uint8_t *encryption_cipher_suite;     size_t encryption_cipher_suite_len;
    const uint8_t *iv;                          size_t iv_len;
    const uint8_t *authentication_cipher_suite; size_t authentication_cipher_suite_len;
    const uint8_t *authentication_bit_mask;     size_t authentication_bit_mask_len; /* 16-bit length */
    const uint8_t *arsn;                        size_t arsn_len;
    const uint8_t *arsn_window;                 size_t arsn_window_len;
} ep_create_sa_params;

int ep_create_sa_payload(const ep_create_sa_params *p, uint8_t *out, size_t out_cap);
int ep_create_sa_mirror_payload(int aead, uint8_t *out, size_t out_cap);

/* Key Activation / Deactivation / Destruction / Verification-less directives: data = the
 * 16-bit key ids (355.1-B-1 §5.4.3–5.4.5). */
int ep_key_mgmt(uint8_t pid, const uint16_t *key_ids, size_t n, ep_len_unit unit,
                uint8_t *out, size_t out_cap);

/*
 * OTAR data field (355.1-B-1 §5.4.2, AES-256-GCM baseline): master key id (2) | IV (12) |
 * encrypted {key id (2) | key (32)} blocks (ct, ct_len) | tag (16). The AEAD itself is done by
 * the SUL shim so this file stays crypto-free. Returns the PDU length.
 */
int ep_otar(uint16_t master_key_id, const uint8_t iv[EP_OTAR_IV_LEN], const uint8_t *ct, size_t ct_len,
            const uint8_t tag[EP_OTAR_TAG_LEN], ep_len_unit unit, uint8_t *out, size_t out_cap);

/* Monitoring & control directives carry no data (355.1-B-1 §5.6). */
int ep_mc(uint8_t pid, ep_len_unit unit, uint8_t *out, size_t out_cap);

/*
 * Wrap an EP PDU in a TC transfer frame: 5-byte primary header (TFVN 0, bypass, no control
 * command), 16-bit carrier SPI (security header), then the PDU. No segment header, no FECF.
 * Returns the frame length, or -1 if out is too small.
 */
int ep_wrap_tc_frame(const uint8_t *ep_pdu, size_t ep_len, uint16_t carrier_spi, uint16_t scid,
                     uint8_t vcid, uint8_t frame_seq, uint8_t *out, size_t out_cap);

/* Plaintext TC frame without a security header (what Crypto_TC_ApplySecurity takes): 5-byte
 * primary header + PDU. Returns the frame length. */
int ep_plain_tc_frame(const uint8_t *ep_pdu, size_t ep_len, uint16_t scid, uint8_t vcid,
                      uint8_t frame_seq, uint8_t *out, size_t out_cap);

/*
 * Channel layout of a TC frame beyond the primary header (managed parameters, CCSDS 232.0-B):
 * an optional 1-byte segment header (sequence flags 0b11 "unsegmented" | 6-bit MAP ID) after the
 * primary header, and an optional 2-byte FECF at the end. ep_tc_frame writes the FECF as a zero
 * placeholder: the caller computes it (ep_build stays crypto- and CRC-free), or leaves it for
 * ApplySecurity, which treats the plaintext's frame length as including it.
 */
typedef struct {
    int     seg_hdr;  /* 1: segment header present */
    uint8_t map_id;   /* its MAP ID (6 bits) */
    int     fecf;     /* 1: 2-byte FECF trailer present */
} ep_tc_layout;

#define EP_TC_PRIMARY_HDR_LEN 5
#define EP_TC_FECF_LEN        2

/* Bytes before the security header (primary + segment header), and after the frame body (FECF). */
size_t ep_tc_hdr_len(const ep_tc_layout *l);
size_t ep_tc_trailer_len(const ep_tc_layout *l);

/* header | [segment header] | body | [FECF placeholder]; the frame-length field counts all of it.
 * Returns the frame length, or -1 if out is too small or the frame exceeds the 10-bit field. */
int ep_tc_frame(const ep_tc_layout *l, const uint8_t *body, size_t n, uint16_t scid, uint8_t vcid,
                uint8_t frame_seq, uint8_t *out, size_t out_cap);

/*
 * TM transfer frame (CCSDS 132.0-B-3 §4.1), fixed length `frame_len` (the managed max_frame_size;
 * TM has no frame-length field): 6-byte primary header (TFVN 0, 10-bit SCID, 3-bit VCID, no OCF,
 * both frame counts 0, data field status "no secondary header, packet order 0, segment length id
 * 0b11, first header pointer 0"), then `body`, then zeros up to frame_len. The caller lays out the
 * security header, data and MAC slots in `body`; whatever it leaves out (MAC, idle data) is zero.
 * Returns frame_len, or -1 if out is too small or body does not fit.
 */
#define EP_TM_PRIMARY_HDR_LEN 6
int ep_tm_frame(const uint8_t *body, size_t n, uint16_t scid, uint8_t vcid, size_t frame_len,
                uint8_t *out, size_t out_cap);

/* Write a frame-length field value verbatim (0..1023), whatever the delivered length. */
void ep_tc_set_fl_field(uint8_t *frame, unsigned fl);
unsigned ep_tc_fl_field(const uint8_t *frame);

/* --- mutators for the A3 / A2 / B1 variants ------------------------------------------- */
void ep_set_len_field(uint8_t *pdu, unsigned value);           /* rewrite bytes 1-2 */
void ep_flip_byte(uint8_t *buf, size_t off);                   /* buf[off] ^= 0xFF */
/* Rewrite the frame-length field of a TC primary header for a frame now `frame_len` long. */
void ep_tc_set_frame_len(uint8_t *frame, size_t frame_len);

/* Symbol base name -> PID within a service group; -1 if unknown. */
int ep_sa_mgmt_pid(const char *base_name);
int ep_key_mgmt_pid(const char *base_name);
int ep_mc_pid(const char *base_name);

#endif /* EP_BUILD_H */
