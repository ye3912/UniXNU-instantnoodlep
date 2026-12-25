/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <sys/types.h>
#include <sys/errno.h>
#include <sys/random.h>
#include <sys/systm.h>
#include <kern/kalloc.h>
#include "kebab_file_keys.h"

extern int kebab_aks_services_start(void);

void
in2020_protected_clear(void *buffer, size_t length)
{
    volatile uint8_t *bytes = buffer;
    while (length--) {
        *bytes++ = 0;
    }
}

int
in2020_protected_data_start(const uint8_t container[16])
{
    /* The signed IN2020 OS carrier UUID. The caller already checked the carrier. */
    static const uint8_t system[16] = {
        0xda, 0xdd, 0x93, 0xf8, 0xdb, 0xbf, 0x4b, 0x17,
        0xa1, 0xdf, 0x0f, 0x11, 0xe6, 0x41, 0x72, 0xf7,
    };
    uint8_t ephemeral_root[32];
    uint8_t *bank = kalloc_data(4096, Z_WAITOK | Z_ZERO);
    if (!bank) {
        return ENOMEM;
    }
    read_random(ephemeral_root, sizeof(ephemeral_root));
    int error = kebab_file_keys_prepare(ephemeral_root, sizeof(ephemeral_root));
    in2020_protected_clear(ephemeral_root, sizeof(ephemeral_root));
    if (!error) {
        error = kebab_file_keys_commit();
    }
    if (!error) {
        error = kebab_device_classbag_create(container, system, bank, 4096);
    }
    if (!error) {
        error = kebab_device_classbag_open(container, system, bank, 4096);
    }
    in2020_protected_clear(bank, 4096);
    kfree_data(bank, 4096);
    if (!error) {
        struct kebab_device_classbag_status state = {0};
        error = kebab_device_classbag_get_status(&state);
        if (!error && (state.version != 1 || state.policy != KEBAB_DEVICE_BAG_FACTORY_NO_PASSCODE ||
            state.available_classes != KEBAB_DEVICE_BAG_CLASS_C_D_MASK)) {
            error = EAUTH;
        }
    }
    if (!error) {
        error = kebab_aks_services_start();
    }
    printf("SMPROT129 BACKEND errno=%d ready=%d ram_only=1\n", error, error == 0);
    if (error) {
        kebab_file_keys_cancel();
    }
    return error;
}
