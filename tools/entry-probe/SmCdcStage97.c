/* SPDX-License-Identifier: MIT */
#include "SmCdcStage91.c"

extern void IOSleep(unsigned int milliseconds);
void smcdc92_bsd_start(void);
__attribute__((noreturn)) void smcdc92_pre_root_hold(void);

void
smcdc92_bsd_start(void)
{
    smcdc91_progress(9);
    const int ready = qcom_usb_debug_init();
    kprintf("SMCDC99 entering BSD initialization, CDC active=%d\n", ready);
}

__attribute__((noreturn)) void
smcdc92_pre_root_hold(void)
{
    smcdc91_draw(0, "R99 UFS INVENTORY PENDING");
    kprintf("SMCDC99 pre-root: BSD through inittodr; waiting for UFS inventory\n");
    for (;;) {
        qcom_usb_debug_poll();
        ++smcdc91_polls;
        IOSleep(1);
    }
}
