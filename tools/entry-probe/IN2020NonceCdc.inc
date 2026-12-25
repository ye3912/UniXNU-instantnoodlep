/* SPDX-License-Identifier: MIT */

/* r152 maintenance only. The normal console backlog never holds this record. */
size_t in2020_nonce_cdc_read(uint8_t *, size_t, uint32_t *);
int in2020_nonce_cdc_send(uint32_t, const uint8_t *, size_t);
size_t dwc3_queue_private(struct dwc3 *, const void *, size_t);

size_t
in2020_nonce_cdc_read(uint8_t *data, size_t bytes, uint32_t *generation)
{
    uint64_t flags;
    size_t read = 0;
    if (!acquire(&flags)) {
        return 0;
    }
    if (!__atomic_load_n(&control_enabled, __ATOMIC_ACQUIRE) &&
        poll_owned() && dwc3_ready(native.core)) {
        *generation = dwc3_rx_generation(native.core);
        read = dwc3_read(native.core, data, bytes);
    }
    release(flags);
    return read;
}

int
in2020_nonce_cdc_send(uint32_t generation, const uint8_t *data, size_t bytes)
{
    uint64_t flags;
    int queued = 0;
    if (!acquire(&flags)) {
        return 0;
    }
    if (!__atomic_load_n(&control_enabled, __ATOMIC_ACQUIRE) &&
        poll_owned() && dwc3_ready(native.core) &&
        dwc3_rx_generation(native.core) == generation) {
        queued = dwc3_queue_private(native.core, data, bytes) == bytes;
    }
    release(flags);
    return queued;
}
