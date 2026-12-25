/* SPDX-License-Identifier: MIT */

enum {
    IN2020_TIME_LISTENER = 0xb,
    IN2020_TIME_BYTES = 2 * IN2020_QSEE_BYTES,
};
static vm_offset_t qsee_time_page;
static uint64_t qsee_time_handle, qsee_time_epoch, qsee_time_started;
static bool qsee_time_ready;

static bool in2020_qsee_buffer_geometry(vm_offset_t, ppnum_t *);

static void
in2020_qsee_time_cache(vm_offset_t page, bool submit)
{
    qsee_cache(page, submit);
    qsee_cache(page + IN2020_QSEE_BYTES, submit);
}

static bool
in2020_qsee_time_begin(uint64_t epoch)
{
    if (epoch < 1704067200ULL || epoch > 4102444800ULL ||
        qsee_available(0x32000201) != 1 || qsee_available(0x32000202) != 1 ||
        qsee_available(0x32000203) != 1) {
        printf("SMTIME154 STOP stage=time_prerequisite\n");
        return false;
    }

    vm_offset_t address = 0;
    const unsigned pages = IN2020_TIME_BYTES / PAGE_SIZE;
    kern_return_t kr = kmem_alloc_contig(kernel_map, &address, IN2020_TIME_BYTES,
        IN2020_TIME_BYTES - 1, (ppnum_t)(UINT32_MAX / PAGE_SIZE), pages - 1,
        KMA_DATA | KMA_ZERO, VM_KERN_MEMORY_IOKIT);
    if (kr != KERN_SUCCESS) {
        printf("SMTIME154 STOP stage=time_allocate kr=%d\n", kr);
        return false;
    }
    ppnum_t first = 0, second = 0;
    if ((address & (IN2020_TIME_BYTES - 1)) ||
        !in2020_qsee_buffer_geometry(address, &first) || first % pages ||
        !in2020_qsee_buffer_geometry(address + IN2020_QSEE_BYTES, &second) ||
        second != first + pages / 2) {
        kmem_free(kernel_map, address, IN2020_TIME_BYTES);
        printf("SMTIME154 STOP stage=time_geometry\n");
        return false;
    }
    const uint64_t pa = ptoa_64(first);
    in2020_qsee_time_cache(address, true);
    struct qsee_result r = qsee_call(0x42000c1e, 4, pa | 6, pa | 6, IN2020_TIME_BYTES | 0x200, 3);
    printf("SMTIME154 BRIDGE transport=%d result=0x%llx valid=%d\n",
        r.status, r.value, r.type != 0);
    if (r.status || r.value || !r.type) {
        printf("SMTIME154 STOP stage=time_bridge buffer_retained=1\n");
        return false;
    }
    const uint64_t handle = r.type;
    r = qsee_call(0x72000201, 0x83, IN2020_TIME_LISTENER, pa, IN2020_TIME_BYTES, 0);
    printf("SMTIME154 REGISTER transport=%d result=0x%llx\n", r.status, r.value);
    if (r.status || r.value) {
        printf("SMTIME154 STOP stage=time_register buffer_retained=1\n");
        return false;
    }

    qsee_time_page = address;
    qsee_time_handle = handle;
    qsee_time_epoch = epoch;
    qsee_time_started = mach_absolute_time();
    qsee_time_ready = true;
    return true;
}

static bool
in2020_qsee_time_end(void)
{
    qsee_time_ready = false;
    struct qsee_result r = qsee_call(0x72000202, 1, IN2020_TIME_LISTENER, 0, 0, 0);
    printf("SMTIME154 DEREGISTER transport=%d result=0x%llx\n", r.status, r.value);
    if (r.status || r.value) {
        printf("SMTIME154 STOP stage=time_deregister buffer_retained=1\n");
        return false;
    }
    r = qsee_call(0x42000c1d, 1, qsee_time_handle, 0, 0, 0);
    if (r.status || r.value) {
        printf("SMTIME154 STOP stage=time_bridge_delete buffer_retained=1\n");
        return false;
    }
    in2020_qsee_time_cache(qsee_time_page, false);
    bzero((void *)qsee_time_page, IN2020_TIME_BYTES);
    in2020_qsee_time_cache(qsee_time_page, true);
    kmem_free(kernel_map, qsee_time_page, IN2020_TIME_BYTES);
    qsee_time_page = qsee_time_handle = 0;
    printf("SMTIME154 RELEASE listener_removed=1 bridge_deleted=1 buffer_freed=1\n");
    return true;
}
