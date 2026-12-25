/* SPDX-License-Identifier: MIT */
#include <os/atomic_private.h>

extern bool in2020_dyld_user_armed;
extern void qcom_usb_debug_poll(void);
extern void IOSleep(unsigned int milliseconds);
extern void thread_terminate_self(void) __attribute__((noreturn));

unsigned int in2020_dyld_entered, in2020_dyld_returned;
unsigned int in2020_dyld_enter_code, in2020_dyld_return_code;

static void
in2020_dyld_cdc_worker(void *argument __unused, wait_result_t wait __unused)
{
    /* A bounded logger for discovery and full-cache signature I/O. */
    for (unsigned int tick = 0; tick < 30000; ++tick) {
        qcom_usb_debug_poll();
        if (tick % 500 == 0) {
            printf("SMEL0120 CDC polls=%u entered=%u last_enter=%u returned=%u last_return=%u\n",
                tick + 1, os_atomic_load(&in2020_dyld_entered, relaxed),
                os_atomic_load(&in2020_dyld_enter_code, relaxed),
                os_atomic_load(&in2020_dyld_returned, relaxed),
                os_atomic_load(&in2020_dyld_return_code, relaxed));
        }
        IOSleep(10);
    }
    thread_terminate_self();
}

static void
in2020_dyld_start_cdc(void)
{
    thread_t worker = THREAD_NULL;
    const kern_return_t result = kernel_thread_start(in2020_dyld_cdc_worker, NULL, &worker);
    printf("SMEL0120 CDC_START kr=%d\n", result);
    if (result == KERN_SUCCESS) {
        thread_deallocate(worker);
    }
}
