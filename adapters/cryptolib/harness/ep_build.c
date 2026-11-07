#include "ep_build.h"

#include <string.h>

unsigned ep_len_value(size_t data_bytes, ep_len_unit unit)
{
    return (unsigned)(unit == EP_LEN_BITS ? data_bytes * 8 : data_bytes);
}

int ep_tlv(uint8_t sg, uint8_t pid, const uint8_t *data, size_t n, unsigned len_field,
           uint8_t *out, size_t out_cap)
{
    if (out_cap < EP_HDR_LEN + n)
        return -1;
    out[0] = (uint8_t)(((sg & 0x03) << 4) | (pid & 0x0F));
    out[1] = (uint8_t)(len_field >> 8);
    out[2] = (uint8_t)(len_field & 0xFF);
    if (n)
        memcpy(out + EP_HDR_LEN, data, n);
    return (int)(EP_HDR_LEN + n);
}

int ep_sa_mgmt(uint8_t pid, uint16_t target_spi, const uint8_t *payload, size_t payload_len,
               ep_len_unit unit, size_t data_len, uint8_t *out, size_t out_cap)
{
    uint8_t data[256];
    size_t n = 2 + payload_len;
    if (data_len > 0)
    {
        if (n > data_len)
            return -1; /* payload overflows data field */
        n = data_len;
    }
    if (n > sizeof data)
        return -1;
    memset(data, 0, n);
    data[0] = (uint8_t)(target_spi >> 8);
    data[1] = (uint8_t)(target_spi & 0xFF);
    if (payload_len)
        memcpy(data + 2, payload, payload_len);
    return ep_tlv(EP_SG_SA_MGMT, pid, data, n, ep_len_value(n, unit), out, out_cap);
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

int ep_create_sa_payload(const ep_create_sa_params *p, uint8_t *out, size_t out_cap)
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

/* Mirror sul_shim.c's configured MAC or AEAD shape; the short ABM fits the EP carrier. */
int ep_create_sa_mirror_payload(int aead, uint8_t *out, size_t cap)
{
    static const uint8_t iv[12] = {0};
    uint8_t abm[96];
    /* 0x01 = CRYPTO_MAC_CMAC_AES256; window 5 = sul_shim.c DATA_ARSNW */
    static const uint8_t cmac = 0x01, gcm = 0x01, arsn[2] = {0x00, 0x01}, mwindow = 5;
    memset(abm, 0xFF, sizeof abm);
    ep_create_sa_params m = {
        .encryption_service = 0, .authentication_service = 1,
        .iv_field_len = 0, .sn_field_len = 2, .pl_field_len = 0, .mac_field_len = 16,
        .encryption_cipher_suite = NULL, .encryption_cipher_suite_len = 0,
        .iv = NULL, .iv_len = 0,
        .authentication_cipher_suite = &cmac, .authentication_cipher_suite_len = 1,
        .authentication_bit_mask = abm, .authentication_bit_mask_len = sizeof abm,
        .arsn = arsn, .arsn_len = sizeof arsn,
        .arsn_window = &mwindow, .arsn_window_len = 1,
    };
    if (aead)
    {
        m.encryption_service = 1;
        m.iv_field_len = sizeof iv;
        m.sn_field_len = 0;
        m.encryption_cipher_suite = &gcm;
        m.encryption_cipher_suite_len = 1;
        m.iv = iv;
        m.iv_len = sizeof iv;
        m.authentication_cipher_suite = NULL;
        m.authentication_cipher_suite_len = 0;
        m.arsn = NULL;
        m.arsn_len = 0;
    }
    return ep_create_sa_payload(&m, out, cap);
}

int ep_key_mgmt(uint8_t pid, const uint16_t *key_ids, size_t n, ep_len_unit unit,
                uint8_t *out, size_t out_cap)
{
    uint8_t data[64];
    if (2 * n > sizeof data)
        return -1;
    for (size_t i = 0; i < n; i++)
    {
        data[2 * i]     = (uint8_t)(key_ids[i] >> 8);
        data[2 * i + 1] = (uint8_t)(key_ids[i] & 0xFF);
    }
    return ep_tlv(EP_SG_KEY_MGMT, pid, data, 2 * n, ep_len_value(2 * n, unit), out, out_cap);
}

int ep_otar(uint16_t master_key_id, const uint8_t iv[EP_OTAR_IV_LEN], const uint8_t *ct, size_t ct_len,
            const uint8_t tag[EP_OTAR_TAG_LEN], ep_len_unit unit, uint8_t *out, size_t out_cap)
{
    uint8_t data[2 + EP_OTAR_IV_LEN + 10 * (2 + EP_OTAR_KEY_LEN) + EP_OTAR_TAG_LEN];
    size_t n = 0;
    if (2 + EP_OTAR_IV_LEN + ct_len + EP_OTAR_TAG_LEN > sizeof data)
        return -1;
    data[n++] = (uint8_t)(master_key_id >> 8);
    data[n++] = (uint8_t)(master_key_id & 0xFF);
    memcpy(data + n, iv, EP_OTAR_IV_LEN);
    n += EP_OTAR_IV_LEN;
    memcpy(data + n, ct, ct_len);
    n += ct_len;
    memcpy(data + n, tag, EP_OTAR_TAG_LEN);
    n += EP_OTAR_TAG_LEN;
    return ep_tlv(EP_SG_KEY_MGMT, EP_PID_OTAR, data, n, ep_len_value(n, unit), out, out_cap);
}

int ep_mc(uint8_t pid, ep_len_unit unit, uint8_t *out, size_t out_cap)
{
    return ep_tlv(EP_SG_MC, pid, NULL, 0, ep_len_value(0, unit), out, out_cap);
}

static int tc_header(uint8_t *out, size_t total, uint16_t scid, uint8_t vcid, uint8_t frame_seq)
{
    if (total - 1 > 0x3FF)
        return -1;
    size_t fl = total - 1; /* CCSDS frame length field is (actual length - 1) */
    const unsigned tfvn = 0, bypass = 1, cc = 0, spare = 0;
    out[0] = (uint8_t)((tfvn << 6) | (bypass << 5) | (cc << 4) | (spare << 2) | ((scid >> 8) & 0x03));
    out[1] = (uint8_t)(scid & 0xFF);
    out[2] = (uint8_t)(((vcid << 2) & 0xFC) | ((fl >> 8) & 0x03));
    out[3] = (uint8_t)(fl & 0xFF);
    out[4] = frame_seq;
    return 0;
}

size_t ep_tc_hdr_len(const ep_tc_layout *l)
{
    return EP_TC_PRIMARY_HDR_LEN + (l->seg_hdr ? 1 : 0);
}

size_t ep_tc_trailer_len(const ep_tc_layout *l)
{
    return l->fecf ? EP_TC_FECF_LEN : 0;
}

int ep_tc_frame(const ep_tc_layout *l, const uint8_t *body, size_t n, uint16_t scid, uint8_t vcid,
                uint8_t frame_seq, uint8_t *out, size_t out_cap)
{
    size_t hdr = ep_tc_hdr_len(l), total = hdr + n + ep_tc_trailer_len(l);
    if (out_cap < total || tc_header(out, total, scid, vcid, frame_seq) < 0)
        return -1;
    if (l->seg_hdr)
        out[EP_TC_PRIMARY_HDR_LEN] = (uint8_t)(0xC0 | (l->map_id & 0x3F)); /* 0b11: unsegmented */
    if (n)
        memcpy(out + hdr, body, n);
    if (l->fecf)
        out[total - 2] = out[total - 1] = 0;
    return (int)total;
}

int ep_tm_frame(const uint8_t *body, size_t n, uint16_t scid, uint8_t vcid, size_t frame_len,
                uint8_t *out, size_t out_cap)
{
    if (frame_len > out_cap || EP_TM_PRIMARY_HDR_LEN + n > frame_len || scid > 0x3FF || vcid > 0x7)
        return -1;
    memset(out, 0, frame_len);
    out[0] = (uint8_t)((scid >> 4) & 0x3F);                         /* TFVN 00 | SCID[9:4] */
    out[1] = (uint8_t)(((scid & 0x0F) << 4) | ((vcid & 0x7) << 1)); /* SCID[3:0] | VCID | OCF flag 0 */
    /* out[2], out[3]: master / virtual channel frame counts, 0 */
    out[4] = 0x18; /* sec hdr 0 | sync 0 | packet order 0 | segment length id 0b11 | FHP[10:8] 0 */
    /* out[5]: FHP[7:0] 0 */
    if (n)
        memcpy(out + EP_TM_PRIMARY_HDR_LEN, body, n);
    return (int)frame_len;
}

static const ep_tc_layout BARE = {0, 0, 0};

int ep_wrap_tc_frame(const uint8_t *ep_pdu, size_t ep_len, uint16_t carrier_spi, uint16_t scid,
                     uint8_t vcid, uint8_t frame_seq, uint8_t *out, size_t out_cap)
{
    uint8_t body[2 + 1024];
    if (ep_len > sizeof body - 2)
        return -1;
    body[0] = (uint8_t)(carrier_spi >> 8);
    body[1] = (uint8_t)(carrier_spi & 0xFF);
    memcpy(body + 2, ep_pdu, ep_len);
    return ep_tc_frame(&BARE, body, 2 + ep_len, scid, vcid, frame_seq, out, out_cap);
}

int ep_plain_tc_frame(const uint8_t *ep_pdu, size_t ep_len, uint16_t scid, uint8_t vcid,
                      uint8_t frame_seq, uint8_t *out, size_t out_cap)
{
    return ep_tc_frame(&BARE, ep_pdu, ep_len, scid, vcid, frame_seq, out, out_cap);
}

void ep_tc_set_fl_field(uint8_t *frame, unsigned fl)
{
    frame[2] = (uint8_t)((frame[2] & 0xFC) | ((fl >> 8) & 0x03));
    frame[3] = (uint8_t)(fl & 0xFF);
}

unsigned ep_tc_fl_field(const uint8_t *frame)
{
    return ((unsigned)(frame[2] & 0x03) << 8) | frame[3];
}

void ep_set_len_field(uint8_t *pdu, unsigned value)
{
    pdu[1] = (uint8_t)(value >> 8);
    pdu[2] = (uint8_t)(value & 0xFF);
}

void ep_flip_byte(uint8_t *buf, size_t off)
{
    buf[off] ^= 0xFF;
}

void ep_tc_set_frame_len(uint8_t *frame, size_t frame_len)
{
    ep_tc_set_fl_field(frame, (unsigned)(frame_len - 1));
}

typedef struct { const char *name; int pid; } ep_name_pid;

static int lookup(const char *base, const ep_name_pid *t, size_t n)
{
    for (size_t i = 0; i < n; i++)
        if (strcmp(t[i].name, base) == 0)
            return t[i].pid;
    return -1;
}

int ep_sa_mgmt_pid(const char *base)
{
    static const ep_name_pid t[] = {
        {"CREATE_SA", EP_PID_CREATE_SA}, {"DELETE_SA", EP_PID_DELETE_SA},
        {"SET_ARSNW", EP_PID_SET_ARSNW}, {"REKEY_SA", EP_PID_REKEY_SA},
        {"EXPIRE_SA", EP_PID_EXPIRE_SA}, {"SET_ARSN", EP_PID_SET_ARSN},
        {"START_SA", EP_PID_START_SA},   {"STOP_SA", EP_PID_STOP_SA},
        {"SA_STATUS_REQUEST", EP_PID_SA_STATUS_REQ}, {"READ_ARSN", EP_PID_READ_ARSN},
    };
    return lookup(base, t, sizeof t / sizeof t[0]);
}

int ep_key_mgmt_pid(const char *base)
{
    static const ep_name_pid t[] = {
        {"OTAR", EP_PID_OTAR}, {"ACTIVATE_KEY", EP_PID_KEY_ACTIVATION},
        {"DEACTIVATE_KEY", EP_PID_KEY_DEACTIVATION}, {"DESTROY_KEY", EP_PID_KEY_DESTRUCTION},
        {"KEY_VERIFY", EP_PID_KEY_VERIFICATION}, {"KEY_INVENTORY", EP_PID_KEY_INVENTORY},
    };
    return lookup(base, t, sizeof t / sizeof t[0]);
}

int ep_mc_pid(const char *base)
{
    static const ep_name_pid t[] = {
        {"PING", EP_PID_PING}, {"LOG_STATUS", EP_PID_LOG_STATUS}, {"DUMP_LOG", EP_PID_DUMP_LOG},
        {"ERASE_LOG", EP_PID_ERASE_LOG}, {"SELF_TEST", EP_PID_SELF_TEST}, {"ALARM_RESET", EP_PID_ALARM_RESET},
    };
    return lookup(base, t, sizeof t / sizeof t[0]);
}
