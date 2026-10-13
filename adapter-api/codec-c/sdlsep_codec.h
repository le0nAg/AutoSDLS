/*
 * Reference encoder for CCSDS 355.1-B-1 SDLS Extended Procedures command PDUs and the TC
 * carrier frame the on-board Recipient ingests them in. Port of the former
 * targets/space/_common/pdu.py; the byte layout is normative, so it is shared code adapters
 * MAY reuse — the protocol (adapter-api/PROTOCOL.md) does not require it.
 *
 * Apache-2.0, like the rest of adapter-api: linking it into a proprietary harness is fine.
 *
 * The two things that vary between implementations are parameters, not code:
 *   - the unit of the EP Data Field Length (bits per 355.1-B-1 §5.3.2.3.1; some stacks use bytes)
 *   - whether the PDU needs a TC carrier frame at all
 */
#ifndef SDLSEP_CODEC_H
#define SDLSEP_CODEC_H

#include <stddef.h>
#include <stdint.h>

/* Service groups, 355.1-B-1 table 5-1 (SA management is "01 or 10"; CryptoLib uses 01). */
#define SDLSEP_SG_KEY_MGMT 0x00
#define SDLSEP_SG_SA_MGMT  0x01
#define SDLSEP_SG_MC       0x03

/* Procedure identifiers, SA-management service group, 355.1-B-1 table 5-1. */
#define SDLSEP_PID_CREATE_SA        0x01
#define SDLSEP_PID_DELETE_SA        0x04
#define SDLSEP_PID_SET_ARSNW        0x05
#define SDLSEP_PID_REKEY_SA         0x06
#define SDLSEP_PID_EXPIRE_SA        0x09
#define SDLSEP_PID_SET_ARSN         0x0A
#define SDLSEP_PID_START_SA         0x0B
#define SDLSEP_PID_STOP_SA          0x0E
#define SDLSEP_PID_SA_STATUS_REQ    0x0F
#define SDLSEP_PID_READ_ARSN        0x00

/* The padded data-field width the CryptoLib prototype always used for simple directives. */
#define SDLSEP_DEFAULT_EP_DATA_LEN 16

typedef enum { SDLSEP_LEN_BITS = 0, SDLSEP_LEN_BYTES = 1 } sdlsep_len_unit;

/* Map a symbol base name ("START_SA", "SET_ARSNW", ...) to its PID; -1 if unknown. */
int sdlsep_sa_mgmt_pid(const char *base_name);

/*
 * One SA-management command PDU: header byte (SG<<4 | PID), 16-bit length, data field
 * (16-bit target SPI + payload, right-padded with zeros to data_len if data_len > 0).
 * Returns the PDU length, or -1 if the payload overflows data_len or out is too small.
 */
int sdlsep_build_sa_mgmt_command(uint8_t pid, uint16_t target_spi,
                                 const uint8_t *payload, size_t payload_len,
                                 sdlsep_len_unit unit, size_t data_len,
                                 uint8_t *out, size_t out_cap);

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
} sdlsep_create_sa_params;

/* Returns the payload length, or -1 if a field does not fit its width or out is too small. */
int sdlsep_create_sa_payload(const sdlsep_create_sa_params *p, uint8_t *out, size_t out_cap);

/*
 * Wrap an EP PDU in a TC transfer frame: 5-byte primary header (TFVN 0, bypass, no control
 * command), 16-bit carrier SPI (security header), then the PDU. No segment header, no FECF.
 * Returns the frame length, or -1 if out is too small.
 */
int sdlsep_wrap_tc_frame(const uint8_t *ep_pdu, size_t ep_len,
                         uint16_t carrier_spi, uint16_t scid, uint8_t vcid, uint8_t frame_seq,
                         uint8_t *out, size_t out_cap);

#endif /* SDLSEP_CODEC_H */
