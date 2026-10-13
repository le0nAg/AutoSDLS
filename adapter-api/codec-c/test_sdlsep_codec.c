/* Golden vectors from the former targets/space/_common/tests/test_pdu.py — the regression
 * anchor: if these pass, the bytes the SUT ingests are unchanged from the AALpy prototype. */
#include "sdlsep_codec.h"

#include <stdio.h>
#include <string.h>

static int failures;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #cond); failures++; } } while (0)

static const uint16_t TARGET_SPI = 14, CARRIER_SPI = 0, MANAGED_SCID = 0x0003;
static const uint8_t EP_VCID = 4;

int main(void)
{
    uint8_t ep[64], frame[128], payload[64];
    int n;

    /* bit length encoding (CryptoLib) */
    n = sdlsep_build_sa_mgmt_command(SDLSEP_PID_STOP_SA, TARGET_SPI, NULL, 0, SDLSEP_LEN_BITS,
                                     SDLSEP_DEFAULT_EP_DATA_LEN, ep, sizeof ep);
    CHECK(n == 3 + SDLSEP_DEFAULT_EP_DATA_LEN);
    const uint8_t stop_bits[] = {0x1E, 0x00, 0x80, 0x00, 0x0E};
    CHECK(memcmp(ep, stop_bits, 5) == 0);
    for (int i = 5; i < n; i++) CHECK(ep[i] == 0);

    /* byte length encoding (bytes-native implementations) */
    n = sdlsep_build_sa_mgmt_command(SDLSEP_PID_STOP_SA, TARGET_SPI, NULL, 0, SDLSEP_LEN_BYTES,
                                     SDLSEP_DEFAULT_EP_DATA_LEN, ep, sizeof ep);
    const uint8_t stop_bytes[] = {0x1E, 0x00, 0x10, 0x00, 0x0E};
    CHECK(n == 19 && memcmp(ep, stop_bytes, 5) == 0);

    /* header byte = SG<<4 | PID, table 5-1 */
    CHECK(sdlsep_sa_mgmt_pid("CREATE_SA") == 0x01 && sdlsep_sa_mgmt_pid("DELETE_SA") == 0x04);
    CHECK(sdlsep_sa_mgmt_pid("REKEY_SA") == 0x06 && sdlsep_sa_mgmt_pid("EXPIRE_SA") == 0x09);
    CHECK(sdlsep_sa_mgmt_pid("START_SA") == 0x0B && sdlsep_sa_mgmt_pid("STOP_SA") == 0x0E);
    CHECK(sdlsep_sa_mgmt_pid("SET_ARSN") == 0x0A && sdlsep_sa_mgmt_pid("SET_ARSNW") == 0x05);
    CHECK(sdlsep_sa_mgmt_pid("PING") == -1);
    n = sdlsep_build_sa_mgmt_command(SDLSEP_PID_REKEY_SA, TARGET_SPI, NULL, 0, SDLSEP_LEN_BITS, 16, ep, sizeof ep);
    CHECK(ep[0] == ((SDLSEP_SG_SA_MGMT << 4) | 0x06));

    /* Delete SA, fig 5-17: exact length */
    n = sdlsep_build_sa_mgmt_command(SDLSEP_PID_DELETE_SA, TARGET_SPI, NULL, 0, SDLSEP_LEN_BYTES, 0, ep, sizeof ep);
    const uint8_t del[] = {0x14, 0x00, 0x02, 0x00, 0x0E};
    CHECK(n == 5 && memcmp(ep, del, 5) == 0);

    /* TC frame layout of the previous shim */
    n = sdlsep_build_sa_mgmt_command(SDLSEP_PID_STOP_SA, TARGET_SPI, NULL, 0, SDLSEP_LEN_BITS, 16, ep, sizeof ep);
    int fl = sdlsep_wrap_tc_frame(ep, (size_t)n, CARRIER_SPI, MANAGED_SCID, EP_VCID, 0, frame, sizeof frame);
    const uint8_t hdr[] = {0x20, 0x03, 0x10, 0x19, 0x00, 0x00, 0x00};
    CHECK(fl == 26 && memcmp(frame, hdr, 7) == 0 && memcmp(frame + 7, ep, (size_t)n) == 0);
    CHECK(frame[3] == fl - 1);

    /* Create SA payload, fig 5-16 */
    const uint8_t zero = 0x00, iv[12] = {0}, w = 0x05;
    sdlsep_create_sa_params p = {
        .encryption_service = 1, .authentication_service = 1,
        .iv_field_len = 12, .sn_field_len = 0, .pl_field_len = 0, .mac_field_len = 16,
        .encryption_cipher_suite = &zero, .encryption_cipher_suite_len = 1,
        .iv = iv, .iv_len = 12,
        .authentication_cipher_suite = &zero, .authentication_cipher_suite_len = 1,
        .authentication_bit_mask = NULL, .authentication_bit_mask_len = 0,
        .arsn = NULL, .arsn_len = 0,
        .arsn_window = &w, .arsn_window_len = 1,
    };
    n = sdlsep_create_sa_payload(&p, payload, sizeof payload);
    CHECK(n == 25);
    CHECK(payload[0] == 0xCC && payload[1] == 0x00 && payload[2] == 0x10);
    CHECK(payload[3] == 1 && payload[4] == 0);
    CHECK(payload[5] == 12); for (int i = 6; i < 18; i++) CHECK(payload[i] == 0);
    CHECK(payload[18] == 1 && payload[19] == 0);
    CHECK(payload[20] == 0 && payload[21] == 0);
    CHECK(payload[22] == 0 && payload[23] == 1 && payload[24] == 0x05);

    /* field widths enforced */
    p.iv_field_len = 64;
    CHECK(sdlsep_create_sa_payload(&p, payload, sizeof payload) == -1);

    /* payload overflow rejected */
    uint8_t big[15]; memset(big, 1, sizeof big);
    CHECK(sdlsep_build_sa_mgmt_command(SDLSEP_PID_REKEY_SA, TARGET_SPI, big, 15, SDLSEP_LEN_BITS, 16, ep, sizeof ep) == -1);

    printf(failures ? "%d FAILED\n" : "all codec tests passed\n", failures);
    return failures ? 1 : 0;
}
