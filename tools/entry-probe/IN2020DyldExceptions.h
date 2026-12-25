/* SPDX-License-Identifier: MIT */
#include <os/atomic_private.h>

extern bool in2020_dyld_user_armed;
extern void in2020_boot_cache_svc(uint64_t);

enum in2020_el0_event_kind {
    IN2020_EL0_TRAP,
    IN2020_EL0_TSD,
    IN2020_EL0_EXCEPTION,
    IN2020_EL0_VM,
    IN2020_EL0_IRQ,
};

static struct in2020_el0_event {
    unsigned int ready;
    enum in2020_el0_event_kind kind;
    uint32_t code;
    int32_t result;
    uint64_t pc, lr, sp, far, tsd, x0, cpsr;
} in2020_el0_events[64];
static unsigned int in2020_el0_count, in2020_el0_after_check, in2020_el0_irqs;

static bool
in2020_el0_pid_one(void)
{
    return in2020_dyld_user_armed && pid_from_task(current_task()) == 1;
}

static void
in2020_el0_record(enum in2020_el0_event_kind kind, arm_saved_state_t *state,
    uint32_t code, uint64_t far, int32_t result)
{
    const unsigned int slot = os_atomic_inc_orig(&in2020_el0_count, relaxed);
    if (slot >= sizeof(in2020_el0_events) / sizeof(in2020_el0_events[0])) {
        return;
    }
    struct in2020_el0_event *event = &in2020_el0_events[slot];
    event->kind = kind;
    event->code = code;
    event->result = result;
    event->pc = get_saved_state_pc(state);
    event->lr = get_saved_state_lr(state);
    event->sp = get_saved_state_sp(state);
    event->far = far;
    event->tsd = __builtin_arm_rsr64("TPIDRRO_EL0");
    event->x0 = get_saved_state_reg(state, 0);
    event->cpsr = get_saved_state_cpsr(state);
    os_atomic_store(&event->ready, 1, release);
}

static void
in2020_el0_capture(arm_saved_state_t *state, uint32_t esr, vm_offset_t far)
{
    if (!in2020_el0_pid_one()) {
        return;
    }
    if (ESR_EC(esr) == ESR_EC_SVC_64) {
        const uint64_t pc = get_saved_state_pc(state);
        if (pc >= 4) {
            in2020_boot_cache_svc(pc - 4);
        }
        const int trap = get_saved_state_svc_number(state);
        if (trap == SYS_shared_region_check_np) {
            os_atomic_store(&in2020_el0_after_check, 1, relaxed);
        }
        if (trap == (int)PLATFORM_SYSCALL_TRAP_NO && get_saved_state_reg(state, 3) == 2) {
            in2020_el0_record(IN2020_EL0_TSD, state, esr, 0, trap);
        } else if (os_atomic_load(&in2020_el0_after_check, relaxed)) {
            in2020_el0_record(IN2020_EL0_TRAP, state, esr, 0, trap);
        }
    } else if (os_atomic_load(&in2020_el0_after_check, relaxed)) {
        in2020_el0_record(IN2020_EL0_EXCEPTION, state, esr, far, 0);
    }
}

static void
in2020_el0_irq(arm_saved_state_t *state)
{
    if (os_atomic_load(&in2020_el0_after_check, relaxed) &&
        PSR64_IS_USER(get_saved_state_cpsr(state)) && in2020_el0_pid_one() &&
        os_atomic_load(&in2020_el0_irqs, relaxed) < 4 &&
        os_atomic_inc_orig(&in2020_el0_irqs, relaxed) < 4) {
        in2020_el0_record(IN2020_EL0_IRQ, state, 0, 0, 0);
    }
}

void in2020_el0_report(void);

void
in2020_el0_report(void)
{
    static const char *const kinds[] = { "TRAP", "TSD", "EXCEPTION", "VM", "IRQ" };
    static unsigned int next, last_count;
    while (next < sizeof(in2020_el0_events) / sizeof(in2020_el0_events[0])) {
        const struct in2020_el0_event *event = &in2020_el0_events[next];
        if (!os_atomic_load(&event->ready, acquire)) {
            break;
        }
        printf("SMEL0121 %s seq=%u esr=0x%x result=%d pc=0x%llx lr=0x%llx sp=0x%llx far=0x%llx tsd=0x%llx x0=0x%llx cpsr=0x%llx\n",
            kinds[event->kind], next + 1, event->code, event->result,
            event->pc, event->lr, event->sp, event->far, event->tsd, event->x0, event->cpsr);
        ++next;
    }
    const unsigned int count = os_atomic_load(&in2020_el0_count, relaxed);
    if (count > sizeof(in2020_el0_events) / sizeof(in2020_el0_events[0]) && count != last_count) {
        printf("SMEL0121 EVENTS total=%u stored=%u\n", count, next);
        last_count = count;
    }
}
