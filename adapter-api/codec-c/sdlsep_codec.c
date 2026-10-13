#include "sdlsep_codec.h"

#include <string.h>

int sdlsep_sa_mgmt_pid(const char *base)
{
    static const struct { const char *name; int pid; } table[] = {
        {"CREATE_SA", SDLSEP_PID_CREATE_SA}, {"DELETE_SA", SDLSEP_PID_DELETE_SA},
        {"SET_ARSNW", SDLSEP_PID_SET_ARSNW}, {"REKEY_SA", SDLSEP_PID_REKEY_SA},
        {"EXPIRE_SA", SDLSEP_PID_EXPIRE_SA}, {"SET_ARSN", SDLSEP_PID_SET_ARSN},
        {"START_SA", SDLSEP_PID_START_SA},   {"STOP_SA", SDLSEP_PID_STOP_SA},
        {"SA_STATUS_REQUEST", SDLSEP_PID_SA_STATUS_REQ}, {"READ_ARSN", SDLSEP_PID_READ_ARSN},
    };
    for (size_t i = 0; i < sizeof table / sizeof table[0]; i++)
        if (strcmp(table[i].name, base) == 0)
            return table[i].pid;
    return -1;
}

int sdlsep_build_sa_mgmt_command(uint8_t pid, uint16_t target_spi,
                                 const uint8_t *payload, size_t payload_len,
                                 sdlsep_len_unit unit, size_t data_len,
                                 uint8_t *out, size_t out_cap)
{
    size_t data = 2 + payload_len;
    if (data_len > 0)
    {
        if (data > data_len)
            return -1; /* payload overflows data field */
        data = data_len;
    }
    if (out_cap < 3 + data)
        return -1;

    size_t length_value = unit == SDLSEP_LEN_BITS ? data * 8 : data;
    out[0] = (uint8_t)((SDLSEP_SG_SA_MGMT << 4) | (pid & 0x0F));
    out[1] = (uint8_t)(length_value >> 8);
    out[2] = (uint8_t)(length_value & 0xFF);
    out[3] = (uint8_t)(target_spi >> 8);
    out[4] = (uint8_t)(target_spi & 0xFF);
    memset(out + 5, 0, data - 2);
    if (payload_len)
        memcpy(out + 5, payload, payload_len);
    return (int)(3 + data);
}

static int put_block8(uint8_t *out, size_t cap, size_t *n, const uint8_t *v, size_t len)
{
    if (len > 255 || *n + 1 + len > cap)
        return -1;
    out[(*n)++] = (uint8_t)len;
    if (len)
        memcpy(out + *n, v, len);
    *n += len;
    return 0;
}

int sdlsep_create_sa_payload(const sdlsep_create_sa_params *p, uint8_t *out, size_t out_cap)
{
    if (p->iv_field_len >= (1u << 6) || p->sn_field_len >= (1u << 6) ||
        p->pl_field_len >= (1u << 2) || p->mac_field_len >= (1u << 8))
        return -1;
    if (out_cap < 3)
        return -1;

    size_t n = 0;
    out[n++] = (uint8_t)(((p->encryption_service ? 1 : 0) << 7) |
                         ((p->authentication_service ? 1 : 0) << 6) | p->iv_field_len);
    out[n++] = (uint8_t)((p->sn_field_len << 2) | p->pl_field_len);
    out[n++] = (uint8_t)p->mac_field_len;

    if (put_block8(out, out_cap, &n, p->encryption_cipher_suite, p->encryption_cipher_suite_len)) return -1;
    if (put_block8(out, out_cap, &n, p->iv, p->iv_len)) return -1;
    if (put_block8(out, out_cap, &n, p->authentication_cipher_suite, p->authentication_cipher_suite_len)) return -1;

    /* authentication bit mask: 16-bit length, per fig 5-16 */
    if (p->authentication_bit_mask_len > 0xFFFF || n + 2 + p->authentication_bit_mask_len > out_cap)
        return -1;
    out[n++] = (uint8_t)(p->authentication_bit_mask_len >> 8);
    out[n++] = (uint8_t)(p->authentication_bit_mask_len & 0xFF);
    if (p->authentication_bit_mask_len)
        memcpy(out + n, p->authentication_bit_mask, p->authentication_bit_mask_len);
    n += p->authentication_bit_mask_len;

    if (put_block8(out, out_cap, &n, p->arsn, p->arsn_len)) return -1;
    if (put_block8(out, out_cap, &n, p->arsn_window, p->arsn_window_len)) return -1;
    return (int)n;
}

int sdlsep_wrap_tc_frame(const uint8_t *ep_pdu, size_t ep_len,
                         uint16_t carrier_spi, uint16_t scid, uint8_t vcid, uint8_t frame_seq,
                         uint8_t *out, size_t out_cap)
{
    size_t total = 5 + 2 + ep_len;
    if (out_cap < total || total - 1 > 0x3FF)
        return -1;
    size_t fl = total - 1; /* CCSDS frame length field is (actual length - 1) */

    const unsigned tfvn = 0, bypass = 1, cc = 0, spare = 0;
    out[0] = (uint8_t)((tfvn << 6) | (bypass << 5) | (cc << 4) | (spare << 2) | ((scid >> 8) & 0x03));
    out[1] = (uint8_t)(scid & 0xFF);
    out[2] = (uint8_t)(((vcid << 2) & 0xFC) | ((fl >> 8) & 0x03));
    out[3] = (uint8_t)(fl & 0xFF);
    out[4] = frame_seq;
    out[5] = (uint8_t)(carrier_spi >> 8);
    out[6] = (uint8_t)(carrier_spi & 0xFF);
    memcpy(out + 7, ep_pdu, ep_len);
    return (int)total;
}
