/* SPDX-License-Identifier: MIT */
#include <os/atomic_private.h>
#include "IN2020MachAllocate.h"

extern bool in2020_dyld_user_armed;
static thread_t in2020_alloc_owner;
static unsigned int in2020_alloc_claimed;
static unsigned int in2020_alloc_count;

static struct in2020_alloc_sample {
    unsigned int ready;
    enum in2020_alloc_phase phase;
    int result;
    uint64_t value;
} in2020_alloc_samples[32];

void
in2020_alloc_note(enum in2020_alloc_phase phase, int result, uint64_t value)
{
    thread_t owner = os_atomic_load(&in2020_alloc_owner, acquire);
    if (owner == THREAD_NULL || owner != current_thread()) {
        return;
    }
    const unsigned int slot = os_atomic_inc_orig(&in2020_alloc_count, relaxed);
    if (slot >= sizeof(in2020_alloc_samples) / sizeof(in2020_alloc_samples[0])) {
        return;
    }
    struct in2020_alloc_sample *sample = &in2020_alloc_samples[slot];
    sample->phase = phase;
    sample->result = result;
    sample->value = value;
    os_atomic_store(&sample->ready, 1, release);
}

void
in2020_alloc_begin(void)
{
    if (in2020_dyld_user_armed && pid_from_task(current_task()) == 1 &&
        os_atomic_cmpxchg(&in2020_alloc_claimed, 0, 1, relaxed)) {
        os_atomic_store(&in2020_alloc_owner, current_thread(), release);
        in2020_alloc_note(IN2020_ALLOC_ENTER, 0, 0);
    }
}

void
in2020_alloc_resume(void)
{
    if (os_atomic_load(&in2020_alloc_owner, acquire) == current_thread()) {
        in2020_alloc_note(IN2020_ALLOC_RESUME, 0, 0);
        os_atomic_store(&in2020_alloc_owner, THREAD_NULL, release);
    }
}

void
in2020_alloc_report(void)
{
    static const char *const names[] = {
        "ENTER", "ARGS", "DISPATCH", "PORT", "PORT_RESULT", "COPYIN", "VM",
        "MAP_LOCK", "MAP_LOCKED", "MAP_SPACE", "MAP_INSERT", "MAP_INSERTED",
        "MAP_EXIT", "VM_RESULT", "COPYOUT", "HANDLER_RESULT", "RETURN", "RESUME",
    };
    static unsigned int next;
    while (next < sizeof(in2020_alloc_samples) / sizeof(in2020_alloc_samples[0])) {
        const struct in2020_alloc_sample *sample = &in2020_alloc_samples[next];
        if (!os_atomic_load(&sample->ready, acquire)) {
            break;
        }
        printf("SMALLOC122 %s seq=%u result=%d value=0x%llx\n",
            names[sample->phase], next + 1, sample->result, sample->value);
        ++next;
    }
}
