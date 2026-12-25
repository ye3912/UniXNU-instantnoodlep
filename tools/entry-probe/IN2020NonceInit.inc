/* SPDX-License-Identifier: MIT */

extern size_t in2020_nonce_cdc_read(uint8_t *, size_t, uint32_t *);
extern int in2020_nonce_cdc_send(uint32_t, const uint8_t *, size_t);
extern void IOSleep(unsigned int);

enum { NONCE_TOKEN_BYTES = 32, NONCE_RECORD_BYTES = 4096 };
static struct {
    uint8_t magic[8];
    uint8_t token[NONCE_TOKEN_BYTES];
    uint8_t record[NONCE_RECORD_BYTES];
    uint8_t digest[32];
} nonce_frame;
static uint8_t *const qsee_nonce_record = nonce_frame.record;
static unsigned qsee_nonce_mode;
static bool qsee_nonce_ok;

static bool
in2020_nonce_read_token(const char *prefix, uint8_t token[NONCE_TOKEN_BYTES],
    uint32_t *generation, bool match, unsigned timeout_ms)
{
    uint8_t input[128], candidate[NONCE_TOKEN_BYTES];
    const size_t prefix_bytes = strlen(prefix);
    size_t cursor = 0;
    uint32_t current = *generation;
    for (unsigned elapsed = 0; elapsed < timeout_ms; elapsed += 10) {
        uint32_t next = current;
        size_t available = in2020_nonce_cdc_read(input, sizeof(input), &next);
        if (current != next) {
            if (match) {
                return false;
            }
            cursor = 0;
            current = next;
        }
        for (size_t i = 0; i < available; ++i) {
            uint8_t byte = input[i];
            if (cursor < prefix_bytes && byte == prefix[cursor]) {
                ++cursor;
            } else if (cursor >= prefix_bytes && cursor < prefix_bytes + NONCE_TOKEN_BYTES &&
                ((byte >= '0' && byte <= '9') || (byte >= 'a' && byte <= 'f'))) {
                candidate[cursor++ - prefix_bytes] = byte;
            } else if (cursor == prefix_bytes + NONCE_TOKEN_BYTES && byte == '\n' &&
                (!match || !memcmp(token, candidate, sizeof(candidate)))) {
                if (!match) {
                    memcpy(token, candidate, sizeof(candidate));
                    *generation = current;
                }
                return true;
            } else {
                cursor = byte == prefix[0] ? 1 : 0;
            }
        }
        if (!match && elapsed % 2000 == 0) {
            printf("SMNONCE152 WAIT receiver=1\n");
        }
        IOSleep(10);
    }
    return false;
}

int in2020_nonce_initialize(void);
int
in2020_nonce_initialize(void)
{
    static bool attempted;
    uint32_t generation = 0;
    if (attempted || !g_crypto_funcs || !g_crypto_funcs->ccsha256_di ||
        !g_crypto_funcs->cchmac_fn) {
        printf("SMNONCE152 STOP stage=preflight\n");
        return EAUTH;
    }
    attempted = true;
    if (!in2020_nonce_read_token("INIT152=", nonce_frame.token, &generation, false, 120000)) {
        printf("SMNONCE152 STOP stage=receiver\n");
        return ETIMEDOUT;
    }
    printf("SMNONCE152 ARMED\n");
    if (!in2020_qsee_nonce_roundtrip()) {
        bzero(&nonce_frame, sizeof(nonce_frame));
        printf("SMNONCE152 STOP stage=keymaster\n");
        return EAUTH;
    }

    memcpy(nonce_frame.magic, "IN2020N1", sizeof(nonce_frame.magic));
    in2020_nonce_sha256(nonce_frame.record, sizeof(nonce_frame.record), nonce_frame.digest);
    bool sent = false;
    for (unsigned retry = 0; retry < 100 && !sent; ++retry) {
        sent = in2020_nonce_cdc_send(generation, (const uint8_t *)&nonce_frame, sizeof(nonce_frame));
        if (!sent) {
            IOSleep(10);
        }
    }
    bzero(nonce_frame.record, sizeof(nonce_frame.record));
    bzero(nonce_frame.digest, sizeof(nonce_frame.digest));
    if (!sent) {
        printf("SMNONCE152 STOP stage=transport\n");
        return EIO;
    }
    printf("SMNONCE152 RECORD_SENT bytes=4096\n");
    if (!in2020_nonce_read_token("DONE152=", nonce_frame.token, &generation, true, 15000)) {
        printf("SMNONCE152 STOP stage=host_ack\n");
        return ETIMEDOUT;
    }
    bzero(&nonce_frame, sizeof(nonce_frame));
    printf("SMNONCE152 COMPLETE host_ack=1\n");
    return 0;
}
