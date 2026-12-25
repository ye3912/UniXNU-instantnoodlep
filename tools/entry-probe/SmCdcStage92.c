/* SPDX-License-Identifier: MIT */
#include "SmCdcStage91.c"

void smcdc92_bsd_start(void);
__attribute__((noreturn)) void smcdc92_pre_root_hold(void);

void
smcdc92_bsd_start(void)
{
    smcdc91_progress(9);
    const int ready = qcom_usb_debug_init();
    kprintf("SMCDC92 entering BSD initialization, CDC active=%d\n", ready);
}

__attribute__((noreturn)) void
smcdc92_pre_root_hold(void)
{
#ifdef SMCDC92_STOP_BEFORE_VFS
    const char checkpoint[] = "SMCDC92 pre-VFS hold: early BSD initialized through IOKitInitializeTime\n";
    smcdc91_draw(0, "R92 BSD PRE-VFS HOLD");
#else
    const char checkpoint[] = "SMCDC92 pre-root hold: BSD initialization returned through inittodr\n";
    smcdc91_draw(0, "R92 BSD PRE-ROOT HOLD");
#endif
    qcom_usb_debug_write(checkpoint, sizeof(checkpoint) - 1);
    for (;;) {
        qcom_usb_debug_poll();
        ++smcdc91_polls;
        for (unsigned int i = 0; i < 4096; ++i) {
            __asm__ volatile("yield" ::: "memory");
        }
    }
}
