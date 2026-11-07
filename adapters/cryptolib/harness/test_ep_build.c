/*
 * Golden test for the adapter-private builder. The reference codec (adapter-api/codec-c) is
 * compiled in here ONLY, as the oracle for the A0 bytes: if these pass, the bytes the SUT
 * ingests for the reproduction gate are unchanged. Everything beyond A0 is pinned by
 * hand-written vectors from CCSDS 355.1-B-1 table 5-1 / §5.4 / §5.6.
 */
#include "ep_build.h"
#include "sdlsep_codec.h"

#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static const uint16_t TARGET_SPI = 14, CARRIER_SPI = 0, MANAGED_SCID = 0x0003;
static const uint8_t EP_VCID = 4;

static int same(const uint8_t *a, int na, const uint8_t *b, int nb)
{
    return na == nb && na > 0 && memcmp(a, b, (size_t)na) == 0;
}

int main(void)
{
    uint8_t ours[128], ref[128], f1[160], f2[160], payload[128], payload2[128];
    int n, m;

    /* --- A0: every simple SA directive, bits unit, padded width (CryptoLib) --- */
    const int pids[] = {EP_PID_START_SA, EP_PID_STOP_SA, EP_PID_REKEY_SA, EP_PID_EXPIRE_SA,
                        EP_PID_DELETE_SA, EP_PID_SET_ARSN, EP_PID_SET_ARSNW};
    for (size_t i = 0; i < sizeof pids / sizeof pids[0]; i++)
    {
        n = ep_sa_mgmt((uint8_t)pids[i], TARGET_SPI, NULL, 0, EP_LEN_BITS, EP_DEFAULT_SA_DATA_LEN, ours, sizeof ours);
        m = sdlsep_build_sa_mgmt_command((uint8_t)pids[i], TARGET_SPI, NULL, 0, SDLSEP_LEN_BITS,
                                         SDLSEP_DEFAULT_EP_DATA_LEN, ref, sizeof ref);
        CHECK(same(ours, n, ref, m));
        /* and in bytes / exact size (the bytes-native shape) */
        n = ep_sa_mgmt((uint8_t)pids[i], TARGET_SPI, NULL, 0, EP_LEN_BYTES, 0, ours, sizeof ours);
        m = sdlsep_build_sa_mgmt_command((uint8_t)pids[i], TARGET_SPI, NULL, 0, SDLSEP_LEN_BYTES, 0, ref, sizeof ref);
        CHECK(same(ours, n, ref, m));
    }
    /* REKEY with a 2-byte key id payload (the new KEY_A binding) */
    const uint8_t kid[2] = {0x00, 0x80};
    n = ep_sa_mgmt(EP_PID_REKEY_SA, TARGET_SPI, kid, 2, EP_LEN_BITS, EP_DEFAULT_SA_DATA_LEN, ours, sizeof ours);
    m = sdlsep_build_sa_mgmt_command(SDLSEP_PID_REKEY_SA, TARGET_SPI, kid, 2, SDLSEP_LEN_BITS, 16, ref, sizeof ref);
    CHECK(same(ours, n, ref, m));
    CHECK(n == 19 && ours[0] == 0x16 && ours[1] == 0x00 && ours[2] == 0x80 && ours[3] == 0x00 && ours[4] == 0x0E
          && ours[5] == 0x00 && ours[6] == 0x80 && ours[7] == 0x00);

    /* Create SA payload, fig 5-16, identical to the codec */
    const uint8_t zero = 0x00, iv[12] = {0}, w = 0x05;
    ep_create_sa_params p = {
        .encryption_service = 1, .authentication_service = 1,
        .iv_field_len = 12, .sn_field_len = 0, .pl_field_len = 0, .mac_field_len = 16,
        .encryption_cipher_suite = &zero, .encryption_cipher_suite_len = 1,
        .iv = iv, .iv_len = 12,
        .authentication_cipher_suite = &zero, .authentication_cipher_suite_len = 1,
        .authentication_bit_mask = NULL, .authentication_bit_mask_len = 0,
        .arsn = NULL, .arsn_len = 0,
        .arsn_window = &w, .arsn_window_len = 1,
    };
    sdlsep_create_sa_params q = {
        .encryption_service = 1, .authentication_service = 1,
        .iv_field_len = 12, .sn_field_len = 0, .pl_field_len = 0, .mac_field_len = 16,
        .encryption_cipher_suite = &zero, .encryption_cipher_suite_len = 1,
        .iv = iv, .iv_len = 12,
        .authentication_cipher_suite = &zero, .authentication_cipher_suite_len = 1,
        .authentication_bit_mask = NULL, .authentication_bit_mask_len = 0,
        .arsn = NULL, .arsn_len = 0,
        .arsn_window = &w, .arsn_window_len = 1,
    };
    n = ep_create_sa_payload(&p, payload, sizeof payload);
    m = sdlsep_create_sa_payload(&q, payload2, sizeof payload2);
    CHECK(same(payload, n, payload2, m));
    n = ep_sa_mgmt(EP_PID_CREATE_SA, TARGET_SPI, payload, (size_t)n, EP_LEN_BITS, 0, ours, sizeof ours);
    m = sdlsep_build_sa_mgmt_command(SDLSEP_PID_CREATE_SA, TARGET_SPI, payload2, (size_t)m, SDLSEP_LEN_BITS, 0, ref, sizeof ref);
    CHECK(same(ours, n, ref, m));

    /* Mirror Create declares the same service and frame fields as the configured SA. */
    n = ep_create_sa_mirror_payload(1, payload, sizeof payload);
    CHECK(n == 120);
    CHECK(payload[0] == 0xCC && payload[1] == 0 && payload[2] == 16);
    CHECK(payload[3] == 1 && payload[4] == 1 && payload[5] == 12); /* AES256-GCM, IV */
    for (int i = 6; i < 18; i++) CHECK(payload[i] == 0);
    CHECK(payload[18] == 0 && payload[19] == 0 && payload[20] == 96); /* no ACS, ABM */
    for (int i = 21; i < 117; i++) CHECK(payload[i] == 0xFF);
    CHECK(payload[117] == 0 && payload[118] == 1 && payload[119] == 5); /* no SN, window */
    CHECK(ep_create_sa_mirror_payload(1, payload, 119) == -1);
    n = ep_create_sa_mirror_payload(0, payload, sizeof payload);
    CHECK(n == 110);
    CHECK(payload[0] == 0x40 && payload[1] == 8 && payload[2] == 16);
    CHECK(payload[3] == 0 && payload[4] == 0 && payload[5] == 1 && payload[6] == 1);
    CHECK(payload[7] == 0 && payload[8] == 96);
    for (int i = 9; i < 105; i++) CHECK(payload[i] == 0xFF);
    CHECK(payload[105] == 2 && payload[106] == 0 && payload[107] == 1);
    CHECK(payload[108] == 1 && payload[109] == 5);

    /* TC carrier frame, identical to the codec */
    n = ep_sa_mgmt(EP_PID_STOP_SA, TARGET_SPI, NULL, 0, EP_LEN_BITS, 16, ours, sizeof ours);
    int fl = ep_wrap_tc_frame(ours, (size_t)n, CARRIER_SPI, MANAGED_SCID, EP_VCID, 0, f1, sizeof f1);
    int fm = sdlsep_wrap_tc_frame(ours, (size_t)n, CARRIER_SPI, MANAGED_SCID, EP_VCID, 0, f2, sizeof f2);
    CHECK(same(f1, fl, f2, fm));
    /* plaintext frame = the same header (with fl - 2) and no SPI */
    int pl = ep_plain_tc_frame(ours, (size_t)n, MANAGED_SCID, EP_VCID, 0, f2, sizeof f2);
    CHECK(pl == fl - 2 && f2[3] == pl - 1 && memcmp(f2 + 5, ours, (size_t)n) == 0);
    ep_tc_set_frame_len(f1, 10);
    CHECK(f1[3] == 9 && (f1[2] & 0xFC) == (EP_VCID << 2));

    /* channel layout: segment header after the primary header, FECF placeholder at the end, fl over all */
    const ep_tc_layout bare = {0, 0, 0}, full = {1, 0x05, 1};
    CHECK(ep_tc_hdr_len(&bare) == 5 && ep_tc_trailer_len(&bare) == 0);
    CHECK(ep_tc_hdr_len(&full) == 6 && ep_tc_trailer_len(&full) == 2);
    pl = ep_tc_frame(&bare, ours, (size_t)n, MANAGED_SCID, EP_VCID, 0, f1, sizeof f1);
    m = ep_plain_tc_frame(ours, (size_t)n, MANAGED_SCID, EP_VCID, 0, f2, sizeof f2);
    CHECK(same(f1, pl, f2, m));
    pl = ep_tc_frame(&full, ours, (size_t)n, MANAGED_SCID, EP_VCID, 0, f1, sizeof f1);
    CHECK(pl == n + 8 && ep_tc_fl_field(f1) == (unsigned)pl - 1 && f1[5] == 0xC5);
    CHECK(memcmp(f1 + 6, ours, (size_t)n) == 0 && f1[pl - 2] == 0 && f1[pl - 1] == 0);
    ep_tc_set_fl_field(f1, 1023);
    CHECK(ep_tc_fl_field(f1) == 1023 && (f1[2] & 0xFC) == (EP_VCID << 2));
    ep_tc_set_fl_field(f1, 0);
    CHECK(ep_tc_fl_field(f1) == 0 && f1[2] == (EP_VCID << 2));
    CHECK(ep_tc_frame(&full, ours, (size_t)n, MANAGED_SCID, EP_VCID, 0, f1, (size_t)n + 7) == -1);

    /* TM frame: fixed length, header fields read back the way Crypto_TM_ProcessSecurity parses them */
    const uint8_t tm_body[] = {0x00, 0x0E, 0x00, 0x02, 0xC0, 0xFF};
    pl = ep_tm_frame(tm_body, sizeof tm_body, 0x3A5, 5, 64, f1, sizeof f1);
    CHECK(pl == 64 && ((f1[0] & 0xC0) >> 6) == 0);
    CHECK(((((unsigned)f1[0] & 0x3F) << 4) | (((unsigned)f1[1] & 0xF0) >> 4)) == 0x3A5);
    CHECK(((f1[1] & 0x0E) >> 1) == 5 && (f1[1] & 0x01) == 0 && (f1[4] & 0x80) == 0 && f1[4] == 0x18 && f1[5] == 0);
    CHECK(memcmp(f1 + EP_TM_PRIMARY_HDR_LEN, tm_body, sizeof tm_body) == 0 && f1[63] == 0);
    CHECK(ep_tm_frame(tm_body, sizeof tm_body, 0x3A5, 5, 64, f1, 63) == -1);
    CHECK(ep_tm_frame(tm_body, sizeof tm_body, 0x400, 0, 64, f1, sizeof f1) == -1);
    CHECK(ep_tm_frame(tm_body, sizeof tm_body, 0, 8, 64, f1, sizeof f1) == -1);

    /* PID tables agree with the codec's */
    const char *names[] = {"CREATE_SA", "DELETE_SA", "SET_ARSNW", "REKEY_SA", "EXPIRE_SA", "SET_ARSN", "START_SA", "STOP_SA", "PING"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        CHECK(ep_sa_mgmt_pid(names[i]) == sdlsep_sa_mgmt_pid(names[i]));

    /* --- B: key management, table 5-1 SG 00 --- */
    const uint16_t k128 = 0x0080;
    n = ep_key_mgmt(EP_PID_KEY_ACTIVATION, &k128, 1, EP_LEN_BITS, ours, sizeof ours);
    const uint8_t act[] = {0x02, 0x00, 0x10, 0x00, 0x80};
    CHECK(n == 5 && memcmp(ours, act, 5) == 0);
    n = ep_key_mgmt(EP_PID_KEY_DESTRUCTION, &k128, 1, EP_LEN_BYTES, ours, sizeof ours);
    CHECK(n == 5 && ours[0] == 0x06 && ours[2] == 0x02);
    CHECK(ep_key_mgmt_pid("OTAR") == 0x01 && ep_key_mgmt_pid("ACTIVATE_KEY") == 0x02 &&
          ep_key_mgmt_pid("DEACTIVATE_KEY") == 0x03 && ep_key_mgmt_pid("DESTROY_KEY") == 0x06 &&
          ep_key_mgmt_pid("START_SA") == -1);

    /* OTAR: mkid | iv | ct | tag, §5.4.2 */
    uint8_t ct[34], tag[16];
    memset(ct, 0xC1, sizeof ct);
    memset(tag, 0x7A, sizeof tag);
    n = ep_otar(0, iv, ct, sizeof ct, tag, EP_LEN_BITS, ours, sizeof ours);
    CHECK(n == 3 + 2 + 12 + 34 + 16);
    CHECK(ours[0] == 0x01 && ours[1] == 0x02 && ours[2] == 0x00); /* 64 bytes = 512 bits = 0x0200 */
    CHECK(ours[3] == 0 && ours[4] == 0 && ours[5 + 12] == 0xC1 && ours[n - 1] == 0x7A);

    /* --- C: M&C, table 5-1 SG 11, no data --- */
    n = ep_mc(EP_PID_PING, EP_LEN_BITS, ours, sizeof ours);
    const uint8_t ping[] = {0x31, 0x00, 0x00};
    CHECK(n == 3 && memcmp(ours, ping, 3) == 0);
    n = ep_mc(EP_PID_ALARM_RESET, EP_LEN_BITS, ours, sizeof ours);
    CHECK(n == 3 && ours[0] == 0x37);
    CHECK(ep_mc_pid("LOG_STATUS") == 0x02 && ep_mc_pid("DUMP_LOG") == 0x03 && ep_mc_pid("ERASE_LOG") == 0x04 &&
          ep_mc_pid("SELF_TEST") == 0x05 && ep_mc_pid("ALARM_RESET") == 0x07);

    /* --- A3 mutants on START_SA --- */
    n = ep_sa_mgmt(EP_PID_START_SA, TARGET_SPI, NULL, 0, EP_LEN_BITS, 16, ours, sizeof ours);
    CHECK(n == 19 && ours[1] == 0x00 && ours[2] == 0x80);
    ep_set_len_field(ours, 16);                       /* LENBYTES */
    CHECK(ours[1] == 0x00 && ours[2] == 0x10);
    ep_set_len_field(ours, 32 * 8);                   /* LENMISMATCH */
    CHECK(ours[1] == 0x01 && ours[2] == 0x00);
    n = ep_tlv(EP_SG_SA_MGMT, EP_PID_UNASSIGNED, ours + 3, 16, 128, ref, sizeof ref);  /* UNDEFINED_PID */
    CHECK(n == 19 && ref[0] == 0x1C);
    n = ep_tlv(EP_SG_MC, EP_PID_START_SA, ours + 3, 16, 128, ref, sizeof ref);         /* WRONG_SG */
    CHECK(ref[0] == 0x3B);
    n = ep_tlv(EP_SG_SA_MGMT, EP_PID_START_SA, NULL, 0, 0, ref, sizeof ref);            /* ZEROLEN */
    CHECK(n == 3 && ref[0] == 0x1B && ref[1] == 0 && ref[2] == 0);
    ep_flip_byte(ref, 2);
    CHECK(ref[2] == 0xFF);

    /* overflow guards */
    CHECK(ep_tlv(EP_SG_MC, EP_PID_PING, NULL, 0, 0, ours, 2) == -1);
    CHECK(ep_sa_mgmt(EP_PID_START_SA, TARGET_SPI, payload, 20, EP_LEN_BITS, 16, ours, sizeof ours) == -1);

    if (failures == 0)
        printf("ep_build: all checks passed\n");
    return failures ? 1 : 0;
}
