/* SPDX-License-Identifier: MIT */

static int
private_tx_reset(struct dwc3 *d)
{
    if (!d->private_tx) {
        return 0;
    }
    if (end_transfer(d, EP_IN)) {
        return -4;
    }
    zero(d->tx, sizeof(d->tx));
    zero(buffer(d, EP_IN), EP_BUFFER_BYTES);
    sync(d, buffer(d, EP_IN), EP_BUFFER_BYTES, DWC3_TO_DEVICE);
    d->tx_head = d->tx_tail = d->tx_used = d->in_length = 0;
    d->zlp_pending = d->private_tx = 0;
    return 0;
}
