/* SPDX-License-Identifier: MIT */
#include <kern/thread.h>
#include <sys/errno.h>
#include <sys/mount_internal.h>
#include <sys/vnode.h>
#include "kebab_spmi_bus.h"

extern void IOSleep(unsigned int);
extern void thread_terminate_self(void) __attribute__((noreturn));
extern int qcom_usb_debug_wait_drained(unsigned int);
extern size_t in2020_nonce_cdc_read(uint8_t *, size_t, uint32_t *);
extern vnode_t rootvnode;
void in2020_fastboot_start(void);

/* GF 0192's reset sync policy synchronizes each writable mount with MNT_WAIT. */
struct fastboot_sync_state {
    vfs_context_t context;
    int error;
};

static int
fastboot_sync_mount(mount_t mount, void *argument)
{
    struct fastboot_sync_state *state = argument;
    if (!(vfs_flags(mount) & MNT_RDONLY)) {
        int error = VFS_SYNC(mount, MNT_WAIT, state->context);
        if (!state->error) state->error = error;
    }
    return VFS_RETURNED;
}

static int
fastboot_sync(void)
{
    if (!rootvnode || !vnode_mount(rootvnode)) return ENODEV;
    struct fastboot_sync_state state = {vfs_context_current(), 0};
    int error = vfs_iterate(0, fastboot_sync_mount, &state);
    return state.error ? state.error : error;
}

static bool
fastboot_hardware_ready(void)
{
    static bool attempted, ready;
    if (attempted) return ready;
    attempted = true;
    if (!kebab_spmi_bus_init()) return false;
    kebab_spmi_pon_prepare();
    kebab_reboot_init();
    struct kebab_spmi_bus_info bus;
    uint8_t pon_status[2];
    kebab_spmi_bus_get_info(&bus);
    ready = bus.write_channel_mapped && kr.imem && kr.psci_probe_sane &&
        kebab_psci_features(KEBAB_PSCI_SYSTEM_RESET) == 0 &&
        kebab_spmi_pon_state(pon_status) == 0;
    return ready;
}

static void
fastboot_cdc_worker(void *argument __unused, wait_result_t result __unused)
{
    uint32_t generation = 0;
    bool ready = false;
    bool invalid = false;
    char line[sizeof("reboot.fastboot")];
    size_t length = 0;
    while (!panic_active()) {
        uint8_t bytes[32];
        uint32_t current = generation;
        size_t count = in2020_nonce_cdc_read(bytes, sizeof(bytes), &current);
        if (current != generation) {
            generation = current;
            length = 0;
            ready = false;
            invalid = false;
        }
        for (size_t index = 0; index < count; index++) {
            const uint8_t byte = bytes[index];
            if (byte != '\n') {
                if (length == sizeof(line) - 1 || byte < ' ' || byte > '~') invalid = true;
                if (!invalid) line[length++] = (char)byte;
                continue;
            }
            line[length] = '\0';
            if (!invalid && !strcmp(line, "reboot.status")) {
                ready = fastboot_hardware_ready();
                printf("IN2020 REBOOT: status=%s\n", ready ? "ready" : "unavailable");
            } else if (!invalid && ready && !strcmp(line, "reboot.fastboot")) {
                ready = false;
                const int error = fastboot_sync();
                if (!error && !panic_active()) kebab_reboot_fastboot(false);
                printf("IN2020 REBOOT: failed sync=%d\n", error);
            }
            length = 0;
            invalid = false;
        }
        IOSleep(50);
    }
    thread_terminate_self();
}

void
in2020_fastboot_start(void)
{
    thread_t thread = THREAD_NULL;
    const kern_return_t result = kernel_thread_start(fastboot_cdc_worker, NULL, &thread);
    printf("IN2020 REBOOT: worker=%d\n", result);
    if (result == KERN_SUCCESS) thread_deallocate(thread);
}
