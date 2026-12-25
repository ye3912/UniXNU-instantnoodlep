/* Run GF's bounded BSD and Mach reports from a normal sleepable callout. */
#include <kern/clock.h>
#include <kern/thread_call.h>
#include <IOKit/IOLib.h>

extern void kebab_backboardd_task_report(task_t);
extern void kebab_springboard_task_report(task_t);
extern void kebab_migrator_task_report(task_t);
extern void kebab_migration_wrapper_task_report(task_t);
extern void kebab_shell_ack_task_report(task_t);

static thread_call_t migration_callout;
static unsigned migration_sample;
static unsigned migration_first_frame_seen;

void in2020_migration_arm(void);
void in2020_migration_first_frame(void);

static void
in2020_migration_sample(thread_call_param_t unused0, thread_call_param_t unused1)
{
    (void)unused0;
    (void)unused1;
    if (panic_active()) {
        return;
    }
    static const uint8_t wrapper_uuid[16] = {
        0xa3, 0x6b, 0x14, 0xaa, 0x98, 0x19, 0x3d, 0x1f,
        0x90, 0x0c, 0xe8, 0x0b, 0x45, 0xc8, 0xea, 0xc7,
    };
    static const uint8_t springboard_uuid[16] = {
        0xe1, 0xa4, 0xfe, 0x7d, 0x29, 0xff, 0x32, 0x69,
        0xb3, 0xab, 0x50, 0xae, 0xd4, 0x0c, 0x44, 0x95,
    };
    static const struct {
        const char *name;
        const char *label;
        const uint8_t *expected_uuid;
        void (*report)(task_t);
    } targets[] = {
        {"com.apple.datamigrator", "MIG", NULL, kebab_migrator_task_report},
        {"com.apple.migrationpluginwrapper", "MIG-W", wrapper_uuid, kebab_migration_wrapper_task_report},
        {"backboardd", "BBOARD", NULL, kebab_backboardd_task_report},
        {"SpringBoard", "UI-SB", NULL, kebab_springboard_task_report},
    };

    const unsigned sample = ++migration_sample;
    printf("SMUI157 SAMPLE_BEGIN round=%u\n", sample);
    for (unsigned i = 0; i < sizeof(targets) / sizeof(targets[0]); i++) {
        struct kebab_migrator_snapshot snapshot = {
            .name = targets[i].name, .expected_uuid = targets[i].expected_uuid,
        };
        proc_iterate(PROC_ALLPROCLIST | PROC_NOWAITTRANS, kebab_migrator_select,
            &snapshot, NULL, NULL);
        printf("SMUI157 TARGET name=%s present=%u pid=%d uid=%u scanned=%u uuid_refused=%u\n",
            targets[i].label, snapshot.task != TASK_NULL, snapshot.pid, snapshot.uid,
            snapshot.scanned, snapshot.uuid_refused);
        if (snapshot.task == TASK_NULL) {
            continue;
        }
        targets[i].report(snapshot.task);
        if (targets[i].report == kebab_springboard_task_report) {
            if (snapshot.uid == 501 && !memcmp(snapshot.uuid, springboard_uuid, sizeof(snapshot.uuid))) {
                kebab_shell_ack_task_report(snapshot.task);
            } else {
                printf("SMUI157 SHELL_REFUSED uuid_or_uid=1\n");
            }
        }
        task_deallocate(snapshot.task);
    }
    kebab_migration_status_report();
    printf("SMUI157 SAMPLE_END round=%u\n", sample);

    if (sample == 1 && !panic_active()) {
        uint64_t deadline;
        clock_interval_to_deadline(120, NSEC_PER_SEC, &deadline);
        thread_call_enter_delayed(migration_callout, deadline);
    }
}

void
in2020_migration_arm(void)
{
    thread_call_t callout = thread_call_allocate_with_options(in2020_migration_sample,
        NULL, THREAD_CALL_PRIORITY_LOW, THREAD_CALL_OPTIONS_ONCE);
    __atomic_store_n(&migration_callout, callout, __ATOMIC_RELEASE);
    printf("SMUI157 READY armed=%u\n", callout != NULL);
}

void
in2020_migration_first_frame(void)
{
    thread_call_t callout = __atomic_load_n(&migration_callout, __ATOMIC_ACQUIRE);
    if (!callout || panic_active() ||
        __atomic_exchange_n(&migration_first_frame_seen, 1u, __ATOMIC_RELAXED)) {
        return;
    }
    uint64_t deadline;
    clock_interval_to_deadline(20, NSEC_PER_SEC, &deadline);
    thread_call_enter_delayed(callout, deadline);
}
