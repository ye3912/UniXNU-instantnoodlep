/* A bounded user-initiated QoS override for the stock CGA startup caller. */
#include <kern/policy_internal.h>
#include <kern/task.h>
#include <kern/thread_call.h>
#include <mach/thread_policy_private.h>

#define CGA_STARTUP_SECONDS 45

static struct in2020_cga_slot {
    thread_call_t call;
    thread_t owner;
    int pid;
} in2020_cga_slots[3];

static void
in2020_cga_qos_release(thread_call_param_t context, thread_call_param_t unused)
{
    (void)unused;
    struct in2020_cga_slot *slot = context;
    thread_t thread = __atomic_exchange_n(&slot->owner, THREAD_NULL, __ATOMIC_ACQ_REL);
    if (!thread) return;

    const uint64_t tid = thread_tid(thread);
    const int result = proc_thread_qos_remove_override(get_threadtask(thread), thread, tid,
        CAST_USER_ADDR_T(slot), THREAD_QOS_OVERRIDE_TYPE_UNKNOWN);
    printf("SMQOS176 RELEASE pid=%d tid=%llu status=%d\n", slot->pid, tid, result);
    thread_deallocate(thread);
}

void in2020_cga_qos_arm(void);
void __attribute__((noinline))
in2020_cga_qos_arm(void)
{
    for (unsigned i = 0; i < sizeof(in2020_cga_slots) / sizeof(in2020_cga_slots[0]); ++i) {
        struct in2020_cga_slot *slot = &in2020_cga_slots[i];
        thread_call_t call = thread_call_allocate_with_options(in2020_cga_qos_release, slot,
            THREAD_CALL_PRIORITY_KERNEL, THREAD_CALL_OPTIONS_ONCE);
        __atomic_store_n(&slot->call, call, __ATOMIC_RELEASE);
    }
}

static void __attribute__((noinline))
in2020_cga_qos_begin(void)
{
    static const uint8_t expected_uuid[] = {
        0x93,0xcb,0xff,0x7f,0xbf,0x73,0x34,0x7f,0x95,0x09,0xd1,0x01,0x87,0x70,0x6d,0x97,
    };
    proc_t process = current_proc();
    char name[16];
    proc_selfname(name, sizeof(name));
    if (strcmp(name, "configd") || proc_getuid(process) != 0 || proc_ppid(process) != 1) return;
    uint8_t uuid[sizeof(expected_uuid)] = {};
    proc_getexecutableuuid(process, uuid, sizeof(uuid));
    if (memcmp(uuid, expected_uuid, sizeof(uuid))) return;

    thread_t thread = current_thread();
    const unsigned pid = (unsigned)proc_getpid(process);
    static uint64_t reservations;
    uint64_t previous = __atomic_load_n(&reservations, __ATOMIC_RELAXED);
    unsigned index;
    uint64_t next;
    do {
        index = (unsigned)previous;
        if ((unsigned)(previous >> 32) == pid || index >= sizeof(in2020_cga_slots) / sizeof(in2020_cga_slots[0])) return;
        next = ((uint64_t)pid << 32) | (index + 1);
    } while (!__atomic_compare_exchange_n(&reservations, &previous, next, false,
        __ATOMIC_RELAXED, __ATOMIC_RELAXED));

    struct in2020_cga_slot *slot = &in2020_cga_slots[index];
    thread_call_t call = __atomic_load_n(&slot->call, __ATOMIC_ACQUIRE);
    const int before = proc_get_effective_thread_policy(thread, TASK_POLICY_QOS);
    if (!call || before <= THREAD_QOS_UNSPECIFIED || before >= THREAD_QOS_USER_INITIATED) {
        printf("SMQOS176 SKIP pid=%u qos=%d ready=%d\n", pid, before, call != NULL);
        return;
    }

    const uint64_t tid = thread_tid(thread);
    const int result = proc_thread_qos_add_override(current_task(), thread, tid, THREAD_QOS_USER_INITIATED,
        TRUE, CAST_USER_ADDR_T(slot), THREAD_QOS_OVERRIDE_TYPE_UNKNOWN);
    if (!result) {
        slot->pid = pid;
        thread_reference(thread);
        __atomic_store_n(&slot->owner, thread, __ATOMIC_RELEASE);
        uint64_t deadline;
        clock_interval_to_deadline(CGA_STARTUP_SECONDS, NSEC_PER_SEC, &deadline);
        thread_call_enter_delayed(call, deadline);
    }
    const int after = proc_get_effective_thread_policy(thread, TASK_POLICY_QOS);
    printf("SMQOS176 BEGIN pid=%u tid=%llu qos_before=%d qos_after=%d status=%d\n",
        pid, tid, before, after, result);
}

static void __attribute__((noinline))
in2020_cga_qos_complete(void)
{
    thread_t thread = current_thread();
    for (unsigned i = 0; i < sizeof(in2020_cga_slots) / sizeof(in2020_cga_slots[0]); ++i) {
        struct in2020_cga_slot *slot = &in2020_cga_slots[i];
        if (__atomic_load_n(&slot->owner, __ATOMIC_ACQUIRE) == thread) {
            thread_call_enter(slot->call);
            return;
        }
    }
}
