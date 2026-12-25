/* SPDX-License-Identifier: MIT */

static bool
in2020_qsee_buffer_geometry(vm_offset_t address, ppnum_t *first)
{
    if ((address & (IN2020_QSEE_BYTES - 1)) || PAGE_SIZE != 4096) {
        return false;
    }
    const ppnum_t page = pmap_find_phys(kernel_pmap, address);
    const unsigned count = IN2020_QSEE_BYTES / PAGE_SIZE;
    if (!page || page % count || ptoa_64(page) > (1ULL << 32) - IN2020_QSEE_BYTES) {
        return false;
    }
    for (unsigned i = 1; i < count; ++i) {
        if (pmap_find_phys(kernel_pmap, address + i * PAGE_SIZE) != page + i) {
            return false;
        }
    }
    *first = page;
    return true;
}

static bool
in2020_qsee_complete(struct qsee_result response)
{
    return response.status == 0 && (response.value == 0 || response.value == UINT32_MAX);
}

enum in2020_qsee_version_result {
    IN2020_QSEE_VERSION_INCOMPLETE,
    IN2020_QSEE_VERSION_REJECTED,
    IN2020_QSEE_VERSION_VALID,
};

static enum in2020_qsee_version_result
in2020_qsee_version(vm_offset_t address, uint64_t pa, uint32_t app)
{
    bzero((void *)address, IN2020_QSEE_BYTES);
    *(uint32_t *)(address + 0x100) = 0x200; /* KEYMASTER_GET_VERSION */
    memset((void *)(address + 0x200), 0xa5, 5 * sizeof(uint32_t));
    uint64_t *extended = (uint64_t *)(address + 0x300);
    extended[0] = pa + 0x200;
    extended[1] = 5 * sizeof(uint32_t);
    qsee_cache(address, true);
    const struct qsee_result result = qsee_call(0x70000001, 0x885, app, pa + 0x100, 4, pa + 0x300);
    printf("SMQSEE142 VERSION transport=%d result=0x%llx attempts=%u\n",
        result.status, result.value, result.attempts);
    if (!in2020_qsee_complete(result)) {
        return IN2020_QSEE_VERSION_INCOMPLETE;
    }
    qsee_cache(address, false);
    if (!result.value) {
        const uint32_t *reply = (const uint32_t *)(address + 0x200);
        const bool valid = !reply[0] && reply[1] >= 2 && reply[1] < 256 &&
            reply[2] < 65536 && reply[3] < 65536 && reply[4] < 65536;
        if (valid) {
            printf("SMQSEE142 VERSION protocol=%u.%u app=%u.%u valid=1\n",
                reply[1], reply[2], reply[3], reply[4]);
            return IN2020_QSEE_VERSION_VALID;
        } else {
            printf("SMQSEE142 VERSION reply_status=%d valid=0\n", (int32_t)reply[0]);
        }
    }
    return IN2020_QSEE_VERSION_REJECTED;
}

void in2020_qsee_lookup(void);
void
in2020_qsee_lookup(void)
{
    printf("SMQSEE142 BEGIN kernel_page=%u buffer=16384 lookup_and_version_only=1\n", (unsigned)PAGE_SIZE);
    if (panic_active() || ml_at_interrupt_context() || get_preemption_level() || !ml_get_interrupts_enabled()) {
        printf("SMQSEE142 STOP stage=context\n");
        return;
    }

    static const uint32_t required[] = {
        0x02000601, 0x32000103, 0x30000001, 0x02000c1c, 0x02000c1e, 0x02000c1d,
    };
    for (unsigned i = 0; i < sizeof(required) / sizeof(required[0]); ++i) {
        if (qsee_available(required[i]) != 1) {
            printf("SMQSEE142 STOP stage=capability target=0x%x\n", required[i]);
            return;
        }
    }

    vm_offset_t address = 0;
    const kern_return_t allocation = kmem_alloc_contig(kernel_map, &address, IN2020_QSEE_BYTES,
        IN2020_QSEE_BYTES - 1, (ppnum_t)(UINT32_MAX / PAGE_SIZE),
        IN2020_QSEE_BYTES / PAGE_SIZE - 1, KMA_DATA | KMA_ZERO, VM_KERN_MEMORY_IOKIT);
    if (allocation != KERN_SUCCESS) {
        printf("SMQSEE142 STOP stage=allocate status=%d\n", allocation);
        return;
    }
    ppnum_t first = 0;
    if (!in2020_qsee_buffer_geometry(address, &first)) {
        printf("SMQSEE142 STOP stage=geometry\n");
        kmem_free(kernel_map, address, IN2020_QSEE_BYTES);
        printf("SMQSEE142 RELEASE bridge_created=0 buffer_freed=1\n");
        return;
    }
    const uint64_t pa = ptoa_64(first);
    printf("SMQSEE142 BUFFER aligned=1 contiguous_pages=4 dma32=1\n");
    struct qsee_result result = qsee_call(0x42000c1c, 0, 0, 0, 0, 0);
    printf("SMQSEE142 BRIDGE_ENABLE transport=%d result=0x%llx\n", result.status, result.value);
    if (result.status || result.value) {
        printf("SMQSEE142 STOP stage=bridge_enable\n");
        /* Enable itself received no buffer address. */
        kmem_free(kernel_map, address, IN2020_QSEE_BYTES);
        printf("SMQSEE142 RELEASE bridge_created=0 buffer_freed=1\n");
        return;
    }

    // One HLOS VMID, read/write permission on each side, no execute.
    qsee_cache(address, true);
    result = qsee_call(0x42000c1e, 4, pa | 6, pa | 6, IN2020_QSEE_BYTES | 0x200, 3);
    printf("SMQSEE142 BRIDGE_CREATE transport=%d result=0x%llx handle_valid=%d\n",
        result.status, result.value, result.type != 0);
    if (result.status || result.value || !result.type) {
        printf("SMQSEE142 STOP stage=bridge_create buffer_retained=1\n");
        return;
    }
    const uint64_t handle = result.type;
    qsee_cache(address, false);
    static const char *const apps[] = { "keymaster64", "keymaster", "km4", "keymint", "hios-no-such-app" };
    const unsigned app_count = sizeof(apps) / sizeof(apps[0]);
    uint32_t version_app = 0;
    bool lookup_valid = true;

    for (unsigned i = 0; i < app_count; ++i) {
        bzero((void *)address, IN2020_QSEE_BYTES);
        strlcpy((char *)address, apps[i], 64);
        qsee_cache(address, true);
        result = qsee_call(0x72000103, 0x22, pa, strlen(apps[i]), 0, 0);
        printf("SMQSEE142 LOOKUP app=%s transport=%d result=0x%llx type=0x%llx attempts=%u\n",
            apps[i], result.status, result.value, result.type, result.attempts);
        if (!in2020_qsee_complete(result)) {
            printf("SMQSEE142 STOP stage=lookup reason=incomplete buffer_retained=1\n");
            return;
        }
        qsee_cache(address, false);
        if (i == app_count - 1 && result.value != UINT32_MAX) {
            printf("SMQSEE142 STOP stage=lookup reason=negative_control\n");
            lookup_valid = false;
            break;
        }
        if (!result.value && (result.type != 0xee01 || !result.data || result.data > UINT32_MAX)) {
            printf("SMQSEE142 STOP stage=lookup reason=invalid_app_reply\n");
            lookup_valid = false;
            break;
        }
        if (!result.value) {
            printf("SMQSEE142 FOUND app=%s\n", apps[i]);
            if (i == 0) {
                version_app = (uint32_t)result.data;
            }
        }
    }
    bool completed = false;
    if (lookup_valid) {
        if (!version_app) {
            printf("SMQSEE142 STOP stage=lookup reason=keymaster64_missing\n");
        } else {
            const enum in2020_qsee_version_result version = in2020_qsee_version(address, pa, version_app);
            if (version == IN2020_QSEE_VERSION_INCOMPLETE) {
                printf("SMQSEE142 STOP stage=version reason=incomplete buffer_retained=1\n");
                return;
            }
            completed = version == IN2020_QSEE_VERSION_VALID;
            if (!completed) {
                printf("SMQSEE142 STOP stage=version reason=reply_rejected\n");
            }
        }
    }

    bzero((void *)address, IN2020_QSEE_BYTES);
    qsee_cache(address, true);
    result = qsee_call(0x42000c1d, 1, handle, 0, 0, 0);
    printf("SMQSEE142 BRIDGE_DELETE transport=%d result=0x%llx\n", result.status, result.value);
    if (result.status || result.value) {
        printf("SMQSEE142 STOP stage=bridge_delete buffer_retained=1\n");
        return;
    }
    qsee_cache(address, false);
    kmem_free(kernel_map, address, IN2020_QSEE_BYTES);
    printf("SMQSEE142 RELEASE bridge_deleted=1 buffer_freed=1\n");
    if (completed) {
        printf("SMQSEE142 DONE\n");
    }
}
