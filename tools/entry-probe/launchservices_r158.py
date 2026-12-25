"""Narrow the GF wait observer to the LaunchServices receiver and installer."""
from functools import partial
import sys

from compile_r134 import once
import migration_r157 as migration

STAGE = 'r158-launchservices-waits'
PARENT = migration.STAGE
DATE = '2026-11-23'
DELAY_SECONDS = 45
MARKERS = (
    b'SMGOP156 FIRST_FULL_FRAME', b'SMNONCE155 ACTIVE',
    b'SMUI158 SAMPLE_BEGIN', b'SMUI158 SAMPLE_END',
    b'LSD-MOBILE', b'LSD-ROOT', b'INSTALLD', b'SMUI158 IMAGE',
)


def bsd_source(source):
    source = once(source, 'unsigned uuid_refused; uint8_t uuid[16];',
                  'unsigned uuid_refused; uint8_t uuid[16]; int expected_uid;')
    name_gate = 'if (!strcmp(name, snapshot->name) && proc_ppid(process) == 1)'
    source = once(source, name_gate, '''const uid_t uid = proc_getuid(process);
    if (!strcmp(name, snapshot->name) && proc_ppid(process) == 1 &&
        (snapshot->expected_uid == -1 || uid == (uid_t)snapshot->expected_uid))''')
    source = once(source, 'snapshot->uid = proc_getuid(process);', 'snapshot->uid = uid;')

    first = 'extern void kebab_backboardd_task_report(task_t);'
    last = 'static thread_call_t migration_callout;'
    source = once(source, migration.between(source, first, last),
                  'extern void in2020_launchservices_task_report(task_t, const char *);\n\n')
    source = once(source, 'static unsigned migration_sample;\n', '')
    first = '    static const uint8_t wrapper_uuid[16]'
    last = '\nvoid\nin2020_migration_arm(void)'
    source = once(source, migration.between(source, first, last), '''    static const struct {
        const char *name, *label;
        int uid;
    } targets[] = {
        {"lsd", "LSD-MOBILE", 501},
        {"lsd", "LSD-ROOT", 0},
        {"installd", "INSTALLD", -1},
    };

    printf("SMUI158 SAMPLE_BEGIN\\n");
    for (unsigned i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
        const char *label = targets[i].label;
        struct kebab_migrator_snapshot snapshot = {
            .name = targets[i].name, .expected_uid = targets[i].uid,
        };
        proc_iterate(PROC_ALLPROCLIST | PROC_NOWAITTRANS, kebab_migrator_select,
            &snapshot, NULL, NULL);
        printf("SMUI158 TARGET name=%s present=%u pid=%d uid=%u scanned=%u\\n",
            label, snapshot.task != TASK_NULL, snapshot.pid, snapshot.uid, snapshot.scanned);
        if (snapshot.task) {
            const unsigned char *u = snapshot.uuid;
            printf("SMUI158 EXEC name=%s uuid=%02x%02x%02x%02x%02x%02x%02x%02x"
                "%02x%02x%02x%02x%02x%02x%02x%02x\\n",
                label, u[0],u[1],u[2],u[3],u[4],u[5],u[6],u[7],
                u[8],u[9],u[10],u[11],u[12],u[13],u[14],u[15]);
            in2020_launchservices_task_report(snapshot.task, label);
            task_deallocate(snapshot.task);
        }
    }
    kebab_migration_status_report();
    printf("SMUI158 SAMPLE_END\\n");
}
''')
    return once(source.replace('SMUI157 READY', 'SMUI158 READY'),
                'clock_interval_to_deadline(20,', f'clock_interval_to_deadline({DELAY_SECONDS},')


def mach_source(source):
    source = source[:source.index('struct kebab_shell_ack_state')]
    # Four reports in the r157 trace were dominated by per-frame output. Keep the
    # same bounded reads and use fewer records by coalescing kernel frame PCs.
    source = once(source, migration.between(source, 'void kebab_pid1_task_report(',
                                           'static bool\nkebab_plugin_user_copy'), '')
    source = once(source, 'IOSleep(100);', 'IOSleep(25);')
    first = '\t\tfor (unsigned frame = 0; frame < frame_count; frame++)'
    last = '        if (have_site)'
    source = once(source, migration.between(source, first, last), '''        if (frame_count) {
            printf("KEBAB %s: tid=%llu kernel_wait_pc=0x%llx kernel_depth=%u\\n",
                label, tid, frames[0], frame_count);
        }
''')
    return source + '''
void in2020_launchservices_task_report(task_t, const char *);

void
in2020_launchservices_task_report(task_t task, const char *label)
{
    task_dyld_info_data_t info = {};
    mach_msg_type_number_t count = TASK_DYLD_INFO_COUNT;
    kern_return_t result = task_info(task, TASK_DYLD_INFO, (task_info_t)&info, &count);
    vm_map_t map = get_task_map_reference(task);
    uint64_t head[2] = {}, current[2] = {}, first[3] = {};
    bool image = result == KERN_SUCCESS && count == TASK_DYLD_INFO_COUNT &&
        info.all_image_info_format == TASK_DYLD_ALL_IMAGE_INFO_64 &&
        info.all_image_info_size >= sizeof(head) &&
        kebab_plugin_user_copy(map, info.all_image_info_addr, head, sizeof(head)) &&
        (uint32_t)(head[0] >> 32) > 0 &&
        kebab_plugin_user_copy(map, head[1], first, sizeof(first)) &&
        kebab_plugin_user_copy(map, info.all_image_info_addr, current, sizeof(current)) &&
        !memcmp(head, current, sizeof(head));
    uint32_t slide;
    task_lock(task);
    slide = task->task_shared_region_slide;
    task_unlock(task);
    if (map != VM_MAP_NULL) vm_map_deallocate(map);
    printf("SMUI158 IMAGE name=%s slide=0x%x first_image_valid=%u first_image=0x%llx\\n",
        label, slide, image, image ? first[0] : 0);
    kebab_task_threads_report(task, label, true, 16);
}
'''


def build():
    from nonce_r155 import build as build_restore

    configure = partial(migration.configure, bsd_transform=bsd_source, mach_transform=mach_source,
                        stage=STAGE, delays=(DELAY_SECONDS,))
    build_restore(STAGE, configure, migration.launch_source)


def package():
    from package_r132 import package as build_image

    build_image(STAGE, PARENT, PARENT, MARKERS, __file__, expected_executables=17, output_date=DATE)


def finish():
    from finalize_r152 import finalize

    finalize(STAGE, 'r155-image4-nonce', (migration.PARENT, PARENT, STAGE), output_date=DATE)


if __name__ == '__main__':
    steps = dict(build=build, package=package, efi=partial(migration.efi, STAGE),
                 verify=partial(migration.verify, STAGE, PARENT, MARKERS), finish=finish)
    step, = sys.argv[1:]
    steps[step]()
