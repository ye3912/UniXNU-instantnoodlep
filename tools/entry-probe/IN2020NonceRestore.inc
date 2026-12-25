/* SPDX-License-Identifier: MIT */

extern bool kebab_aes_nonce_prepare(const unsigned char *, unsigned);
extern bool kebab_aes_nonce_publish(void);
extern void kebab_aes_nonce_cancel(void);

/* A full chunk ends with a short USB packet at both full and high speed. */
enum { NONCE_CHUNK_BYTES = 255 };

static bool
in2020_nonce_read_record(uint32_t generation)
{
    for (unsigned offset = 0; offset < NONCE_RECORD_BYTES; offset += NONCE_CHUNK_BYTES) {
        const unsigned remaining = NONCE_RECORD_BYTES - offset;
        const unsigned chunk = remaining < NONCE_CHUNK_BYTES ? remaining : NONCE_CHUNK_BYTES;
        printf("SMNONCE155 READ offset=%u bytes=%u\n", offset, chunk);
        size_t received = 0;
        for (unsigned retry = 0; retry < 1000 && received < chunk; ++retry) {
            uint32_t next = generation;
            received += in2020_nonce_cdc_read(qsee_nonce_record + offset + received,
                chunk - received, &next);
            if (next != generation) {
                return false;
            }
            if (received != chunk) {
                IOSleep(10);
            }
        }
        if (received != chunk) {
            return false;
        }
    }
    return true;
}

int in2020_nonce_restore(void);
int
in2020_nonce_restore(void)
{
    static bool attempted;
    if (attempted || !g_crypto_funcs || !g_crypto_funcs->ccsha256_di ||
        !g_crypto_funcs->cchmac_fn) {
        printf("SMNONCE155 STOP stage=preflight\n");
        return EAUTH;
    }
    attempted = true;
    uint32_t generation = 0;
    uint8_t token[NONCE_TOKEN_BYTES];
    if (!in2020_nonce_read_token("RESTORE155=", token, &generation, false, IN2020_RESTORE_WAIT_MS)) {
        printf("SMNONCE155 STOP stage=receiver\n");
        return ETIMEDOUT;
    }
    if (!in2020_nonce_read_record(generation)) {
        bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
        printf("SMNONCE155 STOP stage=record_input\n");
        return EIO;
    }
    if (!qsee_nonce_layout(qsee_nonce_record, NONCE_RECORD_BYTES)) {
        bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
        printf("SMNONCE155 STOP stage=record_format\n");
        return EAUTH;
    }
    const bool verified = in2020_qsee_nonce_roundtrip();
    bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
    if (!verified || !kebab_aes_nonce_publish()) {
        kebab_aes_nonce_cancel();
        printf("SMNONCE155 STOP stage=restore_or_publish verified=%u\n", verified);
        return EAUTH;
    }
    printf("SMNONCE155 ACTIVE witness=1 cleanup=1 selectors=2212,2201\n");
    return 0;
}
