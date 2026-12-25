/* SPDX-License-Identifier: MIT */
#include <stdint.h>
#include <pexpert/pexpert.h>
#include <QcomXnuUsbDebug.h>

volatile uint32_t smcdc90_stage;
volatile uint64_t smcdc90_polls;
volatile uint64_t smcdc90_heartbeats;

static uint64_t
ticks90(void)
{
    uint64_t value;
    __asm__ volatile("isb\nmrs %0, cntvct_el0" : "=r"(value) :: "memory");
    return value;
}

__attribute__((noreturn)) void
smcdc90_hold(void)
{
    struct qcom_usb_debug_status status = {0};
    uint64_t frequency, last;
    int initialized;
    smcdc90_stage = 1;
    kprintf("SMCDC90 entering post-EARLY_BOOT CDC checkpoint; init pending\n");
    initialized = qcom_usb_debug_init();
    smcdc90_stage = 2;
    qcom_usb_debug_get_status(&status);
    kprintf("SMCDC90 init=%d phase=%u err=%u prep=%u stage=%u dma=%u domain=%u\n",
        initialized, status.phase, status.error, status.prepare_result,
        status.prepare_stage, status.dma_mode, status.domain_result);
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(frequency));
    last = ticks90();
    smcdc90_stage = 3;
    for (;;) {
        qcom_usb_debug_poll();
        ++smcdc90_polls;
        uint64_t now = ticks90();
        if (frequency && now - last >= frequency) {
            uint64_t daif, tcr, ttbr1, sctlr;
            last = now;
            ++smcdc90_heartbeats;
            qcom_usb_debug_get_status(&status);
            __asm__ volatile("mrs %0, daif\nmrs %1, tcr_el1\nmrs %2, ttbr1_el1\nmrs %3, sctlr_el1"
                : "=r"(daif), "=r"(tcr), "=r"(ttbr1), "=r"(sctlr));
            kprintf("SMCDC90 hold=%llu polls=%llu phase=%u err=%u pending=%llu dropped=%llu DAIF=%llx TCR=%llx TTBR1=%llx SCTLR=%llx\n",
                smcdc90_heartbeats, smcdc90_polls, status.phase, status.error,
                status.buffer_pending, status.dropped, daif, tcr, ttbr1, sctlr);
        }
        /* Bounded hardware pump; CPU polling also works before the BSD worker. */
        uint64_t start = ticks90();
        while (frequency && ticks90() - start < frequency / 1000u)
            __asm__ volatile("yield" ::: "memory");
    }
}
