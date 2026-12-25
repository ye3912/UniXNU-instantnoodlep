"""Order 1b (ArmSmmu4K + SM8250 SMMU Audit) + Order 2 (1.5 GiB Persistent UFS Data & QSEE Key/Nonce Persistence) on 8-core Edge AMP."""
import difflib
from functools import partial
from hashlib import sha256, sha384
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from build_r183_data import DATA_BYTES, qualify
from compile_r134 import once
from compile_r138 import compile_aes
import compile_r149 as work_interval_r149
import fast_desktop_home_r190 as r190
import fast_desktop_r189 as r189
from finalize_r152 import finalize
from identity_r160 import verify_aes
import in2020_backlight_r192 as r192
import in2020_input_r193 as r193
import in2020_keys_r194 as r194
import in2020_smp8_edge_4k_r200 as r200
import in2020_smp8_edge_4k_r201 as r201
import in2020_smp8_edge_4k_r202 as r202
import migration_r157 as migration
import nonce_r155
import qsee_dma_r185 as parent


HERE = Path(__file__).resolve().parent
STAGE = 'r203-sm8250-smmu-persist'
PARENT = parent.STAGE
DATE = '2026-11-30'
SCREEN = parent.SCREEN
DATA = parent.data

SMMU_KIT = Path('/home/ye3912/unixnu-work/UniXNU-ios16/kits/ArmSmmu4K')
RAMBLOCK_DIR = Path('/home/ye3912/unixnu-work/UniXNU-ios16/drivers/RamBlock')
SMMU_KIT_UNITS = (
    'ArmSmmu4K.c',
    'ArmSmmu4KAudit.c',
    'ArmSmmu4KContext.c',
    'ArmSmmu4KLive.c',
    'ArmSmmu4KMmio.c',
    'ArmSmmu4KProgram.c',
    'ArmSmmu4KStreams.c',
    'ArmSmmu4KTableMemory.c',
)

EDGE_CACHE = r200.EDGE_CACHE
EDGE_INC = r200.EDGE_INC
EDGE_OBJ = r200.EDGE_OBJ

PERSIST_BOOT_ARGS = r202.INPUT_BOOT_ARGS + ' in2020-data-persist=1'

MARKERS = tuple(
    marker.replace(b'r202\0', b'r203\0')
          .replace(b'SMUI202', b'SMUI203')
          .replace(b'SMFB202', b'SMFB203')
          .replace(b'SMSKIP202', b'SMSKIP203')
          .replace(b'SMSMP202', b'SMSMP203')
          .replace(b'SMUSB202', b'SMUSB203')
          .replace(b'SMNONCE202', b'SMNONCE203')
    for marker in r202.MARKERS
) + (
    b'SMSMMU203 APPS',
    b'SMSMMU203 KGSL',
    b'SMSMMU203 KIT',
    b'SMSMMU203 SUMMARY',
    b'SMUFS203 STORE_OPEN',
    b'SMPERSIST203 OPEN',
    b'SMPERSIST203 COMMIT',
    b'SMPERSIST203 RESUME',
    b'SMPERSIST203 NONCE',
    b'SMPERSIST203 BANK',
)


def idempotent_aes_glue(glue):
    """Allow in2020_software_aes_prepare() to be called before newfs_apfs and again safely in launchd handoff."""
    glue = once(
        glue,
        'extern "C" int\nin2020_software_aes_prepare(void)\n{\n',
        'static bool in2020_software_aes_ready;\n\n'
        'extern "C" int\nin2020_software_aes_prepare(void)\n{\n'
        '    if (__atomic_load_n(&in2020_software_aes_ready, __ATOMIC_ACQUIRE)) {\n'
        '        return 0;\n'
        '    }\n',
    )
    glue = once(
        glue,
        '    return 0;\n}',
        '    __atomic_store_n(&in2020_software_aes_ready, true, __ATOMIC_RELEASE);\n'
        '    return 0;\n}',
    )
    return glue


def bsd_for_stage(source):
    return (
        r202.bsd_for_stage(source.replace('SMUI203', 'SMUI202'))
        .replace('SMUI202', 'SMUI203')
        .replace('SMSMP202', 'SMSMP203')
        .replace('SMUSB202', 'SMUSB203')
    )


def input_framebuffer_source(source):
    return (
        r202.input_framebuffer_source(source)
        .replace('SMFB202 SHADOW', 'SMFB203 SHADOW')
        .replace('SMFB202 PRESENT', 'SMFB203 PRESENT')
    )


def _adapt_armcpu_for_r203(text):
    return r202._adapt_armcpu_for_r202(text).replace('SMSMP202 TOPO', 'SMSMP203 TOPO')


def fastboot_cdc_persist_source(source):
    """Sync UFS write cache before reboot.fastboot reset."""
    source = r194.smp_fastboot_cdc_source(source)
    source = once(
        source,
        'void in2020_fastboot_start(void);',
        'extern int in2020_ufs_store_sync(void);\nvoid in2020_fastboot_start(void);',
    )
    source = once(
        source,
        'if (!error && !panic_active()) kebab_reboot_fastboot(false);',
        'if (!error && !panic_active()) { (void)in2020_ufs_store_sync(); kebab_reboot_fastboot(false); }',
    )
    return source


def nonce_for_stage(source):
    """Persist TZ-sealed nonce-root.bin in UFS NONCE_BLK (393231), derive deterministic file_keys_root, and support standalone Resumed unwrap."""
    source = r202.nonce_for_stage(source).replace('SMNONCE202', 'SMNONCE203')
    source = (
        'extern int in2020_protected_prepare_hw_root(const unsigned char *, unsigned);\n'
        + source
    )
    source = once(
        source,
        'extern bool kebab_aes_nonce_prepare(const unsigned char *, unsigned);\n',
        'extern bool kebab_aes_nonce_prepare(const unsigned char *, unsigned);\n'
        'extern bool in2020_persist_is_active(void);\n'
        'extern bool in2020_persist_is_resumed(void);\n'
        'extern uint64_t in2020_persist_host_utc(void);\n'
        'extern bool in2020_persist_get_expected_nonce_sha(uint8_t[32]);\n'
        'extern void in2020_persist_record_nonce_sha(const uint8_t[32], uint64_t);\n'
        'extern int in2020_ufs_store_read(uint64_t, uint32_t, void *);\n'
        'extern int in2020_ufs_store_write(uint64_t, uint32_t, const void *);\n'
        'extern int in2020_ufs_store_sync(void);\n',
    )
    # Derive deterministic file_keys_root from hardware-unwrapped 32-byte QSEE secret (separate HMAC domain).
    source = once(
        source,
        '    return !difference && kebab_aes_nonce_prepare((const unsigned char *)(page + 0x3800), 32);',
        '    if (difference) return false;\n'
        '    if (!kebab_aes_nonce_prepare((const unsigned char *)(page + 0x3800), 32)) return false;\n'
        '    {\n'
        '        static const uint8_t fk_domain[] = "UniXNU.in2020.ios16.filekeys.v1";\n'
        '        uint8_t fk_root[32];\n'
        '        g_crypto_funcs->cchmac_fn(g_crypto_funcs->ccsha256_di, 32,\n'
        '            (const unsigned char *)(page + 0x3800), sizeof(fk_domain), fk_domain, fk_root);\n'
        '        const int fk_rc = in2020_protected_prepare_hw_root(fk_root, sizeof(fk_root));\n'
        '        bzero(fk_root, sizeof(fk_root));\n'
        '        if (fk_rc != 0) return false;\n'
        '    }\n'
        '    return true;',
    )
    # Replace in2020_nonce_restore_on_master body to be idempotent and support UFS save (Fresh) / standalone UFS load (Resumed).
    old_body = '''static int __attribute__((noinline))
in2020_nonce_restore_on_master(void)
{
    static bool attempted;
    if (attempted || !g_crypto_funcs || !g_crypto_funcs->ccsha256_di ||
        !g_crypto_funcs->cchmac_fn) {
        printf("SMNONCE155 STOP stage=preflight\\n");
        return EAUTH;
    }
    attempted = true;
    uint32_t generation = 0;
    uint8_t token[NONCE_TOKEN_BYTES];
    if (!in2020_nonce_read_token("RESTORE155=", token, &generation, false, IN2020_RESTORE_WAIT_MS)) {
        printf("SMNONCE155 STOP stage=receiver\\n");
        return ETIMEDOUT;
    }
    if (!in2020_nonce_read_record(generation)) {
        bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
        printf("SMNONCE155 STOP stage=record_input\\n");
        return EIO;
    }
    if (!qsee_nonce_layout(qsee_nonce_record, NONCE_RECORD_BYTES)) {
        bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
        printf("SMNONCE155 STOP stage=record_format\\n");
        return EAUTH;
    }
    const bool verified = in2020_qsee_nonce_roundtrip();
    bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
    if (!verified || !kebab_aes_nonce_publish()) {
        kebab_aes_nonce_cancel();
        printf("SMNONCE155 STOP stage=restore_or_publish verified=%u\\n", verified);
        return EAUTH;
    }
    printf("SMNONCE155 ACTIVE witness=1 cleanup=1 selectors=2212,2201\\n");
    return 0;
}'''
    new_body = '''static bool in2020_nonce_restored_ok;

static void
in2020_nonce_sha256_r203(const uint8_t *data, size_t len, uint8_t out[32])
{
    SHA256_CTX st;
    SHA256_Init(&st);
    SHA256_Update(&st, data, len);
    SHA256_Final(out, &st);
}

static int __attribute__((noinline))
in2020_nonce_restore_on_master(void)
{
    static bool attempted;
    if (in2020_nonce_restored_ok) {
        return 0;
    }
    if (attempted || !g_crypto_funcs || !g_crypto_funcs->ccsha256_di ||
        !g_crypto_funcs->cchmac_fn) {
        printf("SMNONCE155 STOP stage=preflight\\n");
        return EAUTH;
    }
    attempted = true;

    uint8_t record_sha[32] = {0};
    if (in2020_persist_is_resumed()) {
        uint8_t expected_sha[32] = {0};
        const uint64_t saved_utc = in2020_persist_host_utc();
        if (!in2020_persist_get_expected_nonce_sha(expected_sha) ||
            saved_utc < 1704067200ULL || saved_utc > 4102444800ULL ||
            !in2020_ufs_store_read(393231ULL, 1U, qsee_nonce_record)) {
            bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
            printf("SMPERSIST203 NONCE source=ufs status=read_failed\\n");
            return EIO;
        }
        in2020_nonce_sha256_r203(qsee_nonce_record, NONCE_RECORD_BYTES, record_sha);
        if (memcmp(record_sha, expected_sha, 32) != 0 ||
            !qsee_nonce_layout(qsee_nonce_record, NONCE_RECORD_BYTES)) {
            bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
            printf("SMPERSIST203 NONCE source=ufs status=auth_failed\\n");
            return EAUTH;
        }
        in2020_host_utc = saved_utc;
        printf("SMPERSIST203 NONCE source=ufs ufs_blk=393231 standalone=1\\n");
    } else {
        uint32_t generation = 0;
        uint8_t token[NONCE_TOKEN_BYTES];
        if (!in2020_nonce_read_token("RESTORE155=", token, &generation, false, IN2020_RESTORE_WAIT_MS)) {
            printf("SMNONCE155 STOP stage=receiver\\n");
            return ETIMEDOUT;
        }
        if (!in2020_nonce_read_record(generation)) {
            bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
            printf("SMNONCE155 STOP stage=record_input\\n");
            return EIO;
        }
        if (!qsee_nonce_layout(qsee_nonce_record, NONCE_RECORD_BYTES)) {
            bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
            printf("SMNONCE155 STOP stage=record_format\\n");
            return EAUTH;
        }
        if (in2020_persist_is_active()) {
            in2020_nonce_sha256_r203(qsee_nonce_record, NONCE_RECORD_BYTES, record_sha);
            if (!in2020_ufs_store_write(393231ULL, 1U, qsee_nonce_record) ||
                !in2020_ufs_store_sync()) {
                bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
                printf("SMPERSIST203 NONCE saved=0 ufs_blk=393231\\n");
                return EIO;
            }
            in2020_persist_record_nonce_sha(record_sha, in2020_host_utc);
            printf("SMPERSIST203 NONCE saved=1 ufs_blk=393231\\n");
        }
    }

    const bool verified = in2020_qsee_nonce_roundtrip();
    bzero(qsee_nonce_record, NONCE_RECORD_BYTES);
    if (!verified || !kebab_aes_nonce_publish()) {
        kebab_aes_nonce_cancel();
        printf("SMNONCE155 STOP stage=restore_or_publish verified=%u\\n", verified);
        return EAUTH;
    }
    in2020_nonce_restored_ok = true;
    printf("SMNONCE155 ACTIVE witness=1 cleanup=1 selectors=2212,2201\\n");
    return 0;
}'''
    source = once(source, old_body, new_body)
    return source


def launch_for_stage(source):
    """Keep r202 launch sequence intact while allowing Boot 2 direct return from load_init_program."""
    source = SCREEN.parent.launch_source(source)
    source = once(
        source,
        'static void __attribute__((noreturn))\nin2020_launch_after_restore(proc_t p)',
        'static void\nin2020_launch_after_restore(proc_t p)',
    )
    source = once(
        source,
        '    if (switched) {\n'
        '        /* The original thread must take its pending termination AST. */\n'
        '        thread_exception_return();\n'
        '        in2020_first_exec_stop(EIO);\n'
        '    }',
        '    if (in2020_launch_from_init && !error) {\n'
        '        return;\n'
        '    }\n'
        '    if (switched) {\n'
        '        /* The original thread must take its pending termination AST. */\n'
        '        thread_exception_return();\n'
        '        in2020_first_exec_stop(EIO);\n'
        '    }',
    )
    return source


def restore_source(source):
    """Integrate SMMU boot audit, early QSEE nonce before keybag, Boot 1 flush+commit, and Boot 2 resume fast-path."""
    source = r202.restore_source(source).replace('SMSKIP202 PREFS', 'SMSKIP203 PREFS')

    # Add persistence + SMMU externs and forward declarations near top of IN2020FormatStage.h.
    source = once(
        source,
        'extern int in2020_protected_data_start(const uint8_t[16]);',
        'extern int in2020_protected_data_start(const uint8_t[16]);\n'
        'extern void in2020_smmu_audit_boot(void);\n'
        'extern int in2020_software_aes_prepare(void);\n'
        'extern int in2020_nonce_restore(void);\n'
        'extern bool in2020_persist_is_active(void);\n'
        'extern bool in2020_persist_is_resumed(void);\n'
        'extern uint64_t in2020_persist_present_pages(void);\n'
        'extern int in2020_persist_commit(const uint8_t[16]);\n'
        'static uint8_t in2020_format_container_uuid[16];\n'
        'static bool in2020_launch_from_init;\n'
        'static uint64_t in2020_restore_boot_ms(void);\n'
        'static int in2020_format_mount_result(proc_t p);\n'
        'static void in2020_launch_after_restore(proc_t p);',
    )

    # In in2020_format_prepare: run SMMU audit, start RAMData/UFS overlay, run QSEE nonce early when persist active.
    source = once(
        source,
        '    error = in2020_protected_data_start(container);\n'
        '    if (error) {\n'
        '        return error;\n'
        '    }\n'
        '    in2020_format_device = selected;\n'
        '    printf("SMPROT129 FORMAT_TARGET path=%s dev=0x%x provider=ram\\n", in2020_format_path, selected);',
        '    memcpy(in2020_format_container_uuid, container, 16);\n'
        '    in2020_smmu_audit_boot();\n'
        '    if (in2020_persist_is_active()) {\n'
        '        error = in2020_software_aes_prepare();\n'
        '        printf("SMNONCE155 AES_PREPARE early=1 errno=%d\\n", error);\n'
        '        if (error) return error;\n'
        '        error = in2020_nonce_restore();\n'
        '        if (error) return error;\n'
        '    }\n'
        '    error = in2020_protected_data_start(container);\n'
        '    if (error) {\n'
        '        return error;\n'
        '    }\n'
        '    in2020_format_device = selected;\n'
        '    printf("SMPROT129 FORMAT_TARGET path=%s dev=0x%x provider=%s\\n",\n'
        '        in2020_format_path, selected, in2020_persist_is_active() ? "ufs-persist" : "ram");',
    )

    # In in2020_formatter_exec: on Boot 2 (RESUMED), skip newfs_apfs, mount persisted Data, verify Class D, launch /sbin/launchd directly!
    source = once(
        source,
        '    if (in2020_format_device == NODEV || in2020_format_target(p, in2020_format_path, in2020_format_device)) {\n'
        '        return EAUTH;\n'
        '    }\n',
        '    if (in2020_format_device == NODEV || in2020_format_target(p, in2020_format_path, in2020_format_device)) {\n'
        '        return EAUTH;\n'
        '    }\n'
        '    if (in2020_persist_is_resumed()) {\n'
        '        int rerr = in2020_format_mount_result(p);\n'
        '        printf("SMPERSIST203 RESUME errno=%d present=%llu cpx_ios=%llu boot_ms=%llu\\n",\n'
        '            rerr, (unsigned long long)in2020_persist_present_pages(),\n'
        '            (unsigned long long)in2020_ramdata_protected_ios(),\n'
        '            (unsigned long long)in2020_restore_boot_ms());\n'
        '        if (rerr) return rerr;\n'
        '        in2020_launch_from_init = true;\n'
        '        in2020_launch_after_restore(p);\n'
        '        return 0;\n'
        '    }\n',
    )

    # Add Boot 2 Class D readback verification helper right before in2020_format_mount_result.
    verify_resumed = r'''
static int __attribute__((noinline))
in2020_verify_resumed_file(mount_t volume, vfs_context_t context,
    const char *path, const uint8_t *prefix, size_t prefix_len, uint64_t *out_bytes)
{
    vnode_t vp = NULLVP;
    int error = vnode_open(path, O_NOFOLLOW | FREAD, 0, 0, &vp, context);
    if (error) return error;
    struct vnode_attr va;
    VATTR_INIT(&va);
    VATTR_WANTED(&va, va_data_size);
    VATTR_WANTED(&va, va_dataprotect_class);
    error = vnode_getattr(vp, &va, context);
    if (!error && (!vnode_isreg(vp) || vnode_mount(vp) != volume ||
        !VATTR_IS_SUPPORTED(&va, va_data_size) || !VATTR_IS_SUPPORTED(&va, va_dataprotect_class) ||
        va.va_data_size < prefix_len || va.va_data_size == 0 || va.va_dataprotect_class != 4)) {
        error = EAUTH;
    }
    if (!error && prefix && prefix_len > 0) {
        uint8_t buf[64] = {0};
        const size_t want = prefix_len < sizeof(buf) ? prefix_len : sizeof(buf);
        int residual = 0;
        error = vn_rdwr(UIO_READ, vp, (char *)buf, (int)want, 0, UIO_SYSSPACE, IO_NOCACHE,
            vfs_context_ucred(context), &residual, NULL);
        if (!error && (residual || memcmp(buf, prefix, want) != 0)) {
            error = EAUTH;
        }
    }
    if (!error && out_bytes) {
        *out_bytes = va.va_data_size;
    }
    const int cerr = vnode_close(vp, FREAD, context);
    return error ? error : cerr;
}

static int __attribute__((noinline))
in2020_verify_resumed_data(proc_t p, mount_t volume, dev_t actual, vfs_context_t context)
{
    int error = in2020_restore_identity(p, volume, actual);
    uint64_t bag_bytes = 0, buddy_bytes = 0;
    static const uint8_t bplist_hdr[8] = {'b','p','l','i','s','t','0','0'};
    const uint64_t before_reads = in2020_ramdata_class_d_ios(false);
    if (!error) {
        error = in2020_verify_resumed_file(volume, context,
            "/private/var/keybags/systembag.kb", NULL, 0, &bag_bytes);
    }
    if (!error) {
        error = in2020_verify_resumed_file(volume, context,
            "/private/var/mobile/Library/Preferences/com.apple.purplebuddy.plist",
            bplist_hdr, sizeof(bplist_hdr), &buddy_bytes);
    }
    const uint64_t class_d_reads = in2020_ramdata_class_d_ios(false) - before_reads;
    printf("SMPERSIST203 VERIFY errno=%d bag=%llu buddy=%llu class_d_reads=%llu\n",
        error, (unsigned long long)bag_bytes, (unsigned long long)buddy_bytes,
        (unsigned long long)class_d_reads);
    return error;
}
'''
    source = once(
        source,
        'static int\nin2020_format_mount_result(proc_t p)',
        verify_resumed + '\nstatic int\nin2020_format_mount_result(proc_t p)',
    )

    # Branch at end of in2020_format_mount_result: Resumed verifies persisted Class D files; Fresh restores + syncs + commits IN2020K1.
    source = once(
        source,
        '    error = in2020_factory_classes(volume, actual, context);\n'
        '    return error ? error : in2020_restore_data(p, volume, actual, context);',
        '    error = in2020_factory_classes(volume, actual, context);\n'
        '    if (error) return error;\n'
        '    if (in2020_persist_is_resumed()) {\n'
        '        return in2020_verify_resumed_data(p, volume, actual, context);\n'
        '    }\n'
        '    error = in2020_restore_data(p, volume, actual, context);\n'
        '    if (!error && in2020_persist_is_active()) {\n'
        '        error = VFS_SYNC(volume, MNT_WAIT, context);\n'
        '        if (!error) error = in2020_persist_commit(in2020_format_container_uuid);\n'
        '    }\n'
        '    return error;',
    )
    return source


def patch_ufs_transport_r203(source):
    """Enable WriteStore/SyncStore strictly inside disjoint iOS 16 LBA window [0x039647cd, 0x039c47dd)."""
    source = once(
        source,
        '\t\tif (command == Command::WriteStore || command == Command::SyncStore) {\n'
        '\t\t\tr.status = Status::Guard;\n'
        '\t\t\treturn r;\n'
        '\t\t}\n'
        '\t\tif (poisoned) return r;',
        '\t\tif (poisoned) return r;',
    )
    source = once(
        source,
        'constexpr uint32_t kStoreFirst = 0x039c47dd;\n'
        'constexpr uint32_t kStoreEnd = 0x03a847f6;',
        'constexpr uint32_t kStoreFirst = 0x039c47dd;\n'
        'constexpr uint32_t kStoreEnd = 0x03a847f6;\n'
        '// Disjoint iOS 16 1.5 GiB store + 3 key/meta blocks strictly below iPadOS 17 OwnerData.\n'
        'constexpr uint32_t kIos16StoreFirst = 0x039647cd;\n'
        'constexpr uint32_t kIos16StoreEnd = 0x039c47dd;\n'
        'static_assert(kIos16StoreEnd == kStoreFirst, "disjoint from iPadOS 17 OwnerData");\n'
        'static_assert(kIos16StoreEnd - kIos16StoreFirst == 1 + 12 + 393216 + 3, "1.5 GiB iOS 16 store geometry");',
    )
    source = once(
        source,
        '\t\tif (write && (lba < kStoreFirst || lba >= kStoreEnd || !source)) {',
        '\t\tif (write && (lba < kIos16StoreFirst || lba >= kIos16StoreEnd || !source)) {',
    )
    source = once(
        source,
        '\t\tif (write) {\n'
        '\t\t\tvolatile uint8_t *data = port.bytes + kData;\n'
        '\t\t\tfor (unsigned i = 0; i < 4096; ++i) data[i] = source[i];\n'
        '\t\t}',
        '\t\tif (write) {\n'
        '\t\t\tmemcpy(reinterpret_cast<void *>(reinterpret_cast<uintptr_t>(port.bytes) + kData), source, 4096);\n'
        '\t\t}',
    )
    # Apply r189 fast-submit optimization (skip diagnostic CRC on production reads).
    source = once(
        source,
        '\tResult submit(Port &port, Command command, uint32_t lba = 0, const uint8_t *source = nullptr)\n',
        '\tResult submit(Port &port, Command command, uint32_t lba = 0, const uint8_t *source = nullptr, bool computeDiag = true)\n',
    )
    source = once(
        source,
        '\t\t\t\t\tconst volatile uint8_t *data = port.bytes + kData;\n'
        '\t\t\t\t\tfor (unsigned i = 0; i < sizeof(r.data); i++) r.data[i] = data[i];\n'
        '\t\t\t\t\tif (command == Command::ReadBlock) {\n',
        '\t\t\t\t\tconst volatile uint8_t *data = port.bytes + kData;\n'
        '\t\t\t\t\tif (computeDiag || command != Command::ReadBlock) {\n'
        '\t\t\t\t\t\tfor (unsigned i = 0; i < sizeof(r.data); i++) r.data[i] = data[i];\n'
        '\t\t\t\t\t}\n'
        '\t\t\t\t\tif (computeDiag && command == Command::ReadBlock) {\n',
    )
    return source


def compile_ufs_persist_r203(scope):
    """Build r203 UfsPartitions.o with fast reads + guarded disjoint iOS 16 store write/sync backend."""
    work, evidence = scope['w'], scope['E']
    old_obj = work / 'UfsPartitions.o'
    assert old_obj.is_file() and old_obj not in scope['compiled']
    ufs_partitions = work / 'ufs-partitions'
    userdata_headers = work / 'userdata-headers'
    assert (ufs_partitions / 'NativeUfs.cpp').is_file()
    assert (ufs_partitions / 'Probe59Transport.h').is_file()
    assert (userdata_headers / 'IN2020UserdataWindows.h').is_file()

    fast_dir = work / 'ufs-persist'
    fast_dir.mkdir()
    (fast_dir / 'NativeUfs.cpp').write_bytes((ufs_partitions / 'NativeUfs.cpp').read_bytes())
    (fast_dir / 'Probe59Runner.h').write_bytes((ufs_partitions / 'Probe59Runner.h').read_bytes())

    transport_before = (ufs_partitions / 'Probe59Transport.h').read_text()
    transport_after = patch_ufs_transport_r203(transport_before)
    (fast_dir / 'Probe59Transport.h').write_text(transport_after)

    block_before = (r189.UFS_SOURCE / 'Probe65Block.h').read_text()
    block_after = r189.patch_ufs_block(block_before)
    (fast_dir / 'Probe65Block.h').write_text(block_after)

    win_before = (userdata_headers / 'IN2020UserdataWindows.h').read_text()
    win_after = once(
        win_before,
        '    in2020_userdata_context = &context;',
        '    __atomic_store_n(&in2020_userdata_context, &context, __ATOMIC_RELEASE);',
    ) + '\n' + (HERE / 'IN2020UfsStore.inc').read_text()
    (fast_dir / 'IN2020UserdataWindows.h').write_text(win_after)

    changes = []
    changes.extend(difflib.unified_diff(
        transport_before.splitlines(True), transport_after.splitlines(True),
        'a/Probe59Transport.h', 'b/Probe59Transport.h',
    ))
    changes.extend(difflib.unified_diff(
        block_before.splitlines(True), block_after.splitlines(True),
        'a/Probe65Block.h', 'b/Probe65Block.h',
    ))
    (evidence / 'ufs-persist-r203.patch').write_text(''.join(changes))

    record_path = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record_path.read_text().strip().rstrip(',')))
    new_obj = fast_dir / 'UfsPartitions.o'
    command = [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(fast_dir),
        '-I', str(HERE),
        '-I', str(userdata_headers),
        '-I', str(ufs_partitions),
        '-I', str(r189.UFS_SOURCE),
        '-I', str(r189.UFS_SOURCE.parents[1] / 'package'),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', fast_dir / 'NativeUfs.cpp', '-o', new_obj,
    ]
    scope['run']('compile-r203-ufs-persist', command, cwd)

    ufs_meta = json.loads((evidence / 'ufs-source.json').read_bytes())
    pinned = ufs_meta['bindings']
    deps = subprocess.check_output(['llvm-nm', '-uj', new_obj], env=scope['ENV'], text=True).splitlines()
    names = ('IOBlockStorageDevice', 'IOBlockStorageDriver', 'IOMedia', 'IOStorage',
             'IOPartitionScheme', 'IOGUIDPartitionScheme')
    imports = sorted(name for name in deps if any(cls in name for cls in names))
    assert imports and set(imports) <= set(pinned), set(imports) - set(pinned)

    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'ufs-persist-r203.json', dict(
        previous_object_sha256=scope['sha'](old_obj.read_bytes()),
        object_sha256=scope['sha'](new_obj.read_bytes()),
        store_first=hex(0x039647cd),
        store_end_exclusive=hex(0x039c47dd),
        ipados_store_first=hex(0x039c47dd),
        store_blocks=393232,
        disjoint_from_ipados17=True,
        fua_writes=True,
        storage_imports=imports,
    ))


def compile_persist_ramdata_r203(scope):
    """Replace IN2020DataRamBlock.o with PersistOverlay + lazy-read + FUA write-through + IN2020K1 commit."""
    work, evidence = scope['w'], scope['E']
    data_ram_dir = work / 'data-ram'
    old_obj = data_ram_dir / 'IN2020DataRamBlock.o'
    assert old_obj.is_file() and old_obj in scope['inputs'] and old_obj not in scope['compiled']

    persist_dir = work / 'data-persist'
    persist_dir.mkdir()

    # Transform IN2020RamDataProtection.h to allow persisted Data volume on Resumed boot.
    prot_hdr = (HERE / 'IN2020RamDataProtection.h').read_text()
    prot_hdr = once(
        prot_hdr,
        'extern "C" bool in2020_ramdata_select(dev_t *, char *, size_t);',
        'extern "C" bool in2020_ramdata_select(dev_t *, char *, size_t);\n'
        'extern "C" bool in2020_persist_is_resumed(void);',
    )
    prot_hdr = once(
        prot_hdr,
        '    if (!in2020_ramdata_select(&seed, seed_name, sizeof(seed_name)) ||\n'
        '        in2020_ramdata_find_media(false, device, name, size) ||\n'
        '        !in2020_ramdata_find_media(true, device, name, size) || *device == seed) {\n'
        '        return false;\n'
        '    }',
        '    if (!in2020_ramdata_select(&seed, seed_name, sizeof(seed_name))) {\n'
        '        return false;\n'
        '    }\n'
        '    if (!in2020_persist_is_resumed() && in2020_ramdata_find_media(false, device, name, size)) {\n'
        '        return false;\n'
        '    }\n'
        '    if (!in2020_ramdata_find_media(true, device, name, size) || *device == seed) {\n'
        '        return false;\n'
        '    }',
    )
    (persist_dir / 'IN2020RamDataProtection.h').write_text(prot_hdr)

    # Transform IN2020DataRamBlock.cpp cleanly.
    src = (HERE / 'IN2020DataRamBlock.cpp').read_text()
    src = once(
        src,
        '#include "IN2020DataIdentity.h"\n',
        '#include "IN2020DataIdentity.h"\n'
        '#include "PersistOverlay.h"\n'
        '#include "IN2020PersistMeta.h"\n'
        '#include <kern/clock.h>\n'
        'extern "C" int in2020_ufs_store_sync(void);\n',
    )
    src = once(
        src,
        '#if defined(IN2020_PROTECTED_DATA)\n    uint8_t *bounce = nullptr;\n#endif\npublic:',
        '#if defined(IN2020_PROTECTED_DATA)\n    uint8_t *bounce = nullptr;\n#endif\n'
        '    persist::Overlay overlay;\n'
        '    uint8_t *overlayBits = nullptr;\n'
        '    uint8_t *dirtyBits = nullptr;\n'
        '    uint8_t *loadedBits = nullptr;\n'
        '    bool persistActive = false;\n'
        '    bool persistResumed = false;\n'
        '    bool writeThrough = false;\n'
        '    bool persistBroken = false;\n'
        '    uint64_t persistLazyReads = 0;\n'
        '    uint64_t persistWrites = 0;\n'
        '    uint8_t seedSha[32] = {};\n'
        '    bool persistInit(const uint8_t digest[32]);\n'
        '    bool persistEnsureLoadedLocked(uint64_t block, uint64_t count);\n'
        '    bool persistAfterWriteLocked(uint64_t block, uint64_t count, const uint8_t *address);\n'
        'public:\n'
        '    int persistFlushProvisioned(void);',
    )
    src = once(
        src,
        '    IOReturn doSynchronizeCache() override\n'
        '    {\n'
        '        IOLockLock(gate);\n'
        '        bool ready = online;\n'
        '        IOLockUnlock(gate);\n'
        '        return ready ? kIOReturnSuccess : kIOReturnNotReady;\n'
        '    }',
        '    IOReturn doSynchronizeCache() override\n'
        '    {\n'
        '        IOLockLock(gate);\n'
        '        bool ready = online;\n'
        '        bool needSync = ready && persistActive && writeThrough;\n'
        '        bool broken = persistBroken;\n'
        '        IOLockUnlock(gate);\n'
        '        if (!ready) return kIOReturnNotReady;\n'
        '        if (broken) return kIOReturnIOError;\n'
        '        if (needSync && !in2020_ufs_store_sync()) return kIOReturnIOError;\n'
        '        return kIOReturnSuccess;\n'
        '    }',
    )
    src = once(
        src,
        '    data = input;\n'
        '    __atomic_store_n(&online, true, __ATOMIC_RELEASE);\n'
        '    IOLog("SMDATA127 SEED bytes=%u uuid=%s\\n", IN2020_DATA_SIZE, IN2020_DATA_UUID);\n'
        '    registerService();',
        '    data = input;\n'
        '    if (!persistInit(digest)) {\n'
        '        return false;\n'
        '    }\n'
        '    __atomic_store_n(&online, true, __ATOMIC_RELEASE);\n'
        '    IOLog("SMDATA127 SEED bytes=%u uuid=%s\\n", IN2020_DATA_SIZE, IN2020_DATA_UUID);\n'
        '    registerService();',
    )
    src = once(
        src,
        '    if (gate) {\n        IOLockFree(gate);\n    }',
        '    const size_t bbBytes = size_t(persist::bitmapBlocks(IN2020_PERSIST_PAGES) * persist::kBlock);\n'
        '    if (overlayBits) { IOFree(overlayBits, bbBytes); overlayBits = nullptr; }\n'
        '    if (dirtyBits) { IOFree(dirtyBits, bbBytes); dirtyBits = nullptr; }\n'
        '    if (loadedBits) { IOFree(loadedBits, bbBytes); loadedBits = nullptr; }\n'
        '    if (gate) {\n        IOLockFree(gate);\n    }',
    )
    src = once(
        src,
        '    uint8_t *address = data + block * 4096;\n'
        '#if defined(IN2020_PROTECTED_DATA)\n'
        '    if (crypto.active) {\n'
        '        uint64_t completed = 0;\n'
        '        IOReturn status = in2020_ramdata_cpx_transfer(buffer, address, bytes, crypto, bounce, completed);\n'
        '#if defined(IN2020_FACTORY_DATA_CLASSES)\n'
        '        if (status == kIOReturnSuccess && completed == bytes) {\n'
        '            in2020_ramdata_count_class_d(attributes, direction == kIODirectionOut);\n'
        '        }\n'
        '#endif\n'
        '        IOLockUnlock(gate);\n'
        '        completion->action(completion->target, completion->parameter, status, completed);\n'
        '        return kIOReturnSuccess;\n'
        '    }\n'
        '#endif\n'
        '    const uint64_t copied = direction == kIODirectionIn ?\n'
        '        buffer->writeBytes(0, address, bytes) : buffer->readBytes(0, address, bytes);\n'
        '    IOLockUnlock(gate);\n'
        '    completion->action(completion->target, completion->parameter,\n'
        '        copied == bytes ? kIOReturnSuccess : kIOReturnIOError, copied);',
        '    uint8_t *address = data + block * 4096;\n'
        '    if (direction == kIODirectionIn && !persistEnsureLoadedLocked(block, count)) {\n'
        '        IOLockUnlock(gate);\n'
        '        completion->action(completion->target, completion->parameter, kIOReturnIOError, 0);\n'
        '        return kIOReturnSuccess;\n'
        '    }\n'
        '#if defined(IN2020_PROTECTED_DATA)\n'
        '    if (crypto.active) {\n'
        '        uint64_t completed = 0;\n'
        '        IOReturn status = in2020_ramdata_cpx_transfer(buffer, address, bytes, crypto, bounce, completed);\n'
        '        if (status == kIOReturnSuccess && completed == bytes && direction == kIODirectionOut) {\n'
        '            if (!persistAfterWriteLocked(block, count, address)) {\n'
        '                status = kIOReturnIOError;\n'
        '                completed = 0;\n'
        '            }\n'
        '        }\n'
        '#if defined(IN2020_FACTORY_DATA_CLASSES)\n'
        '        if (status == kIOReturnSuccess && completed == bytes) {\n'
        '            in2020_ramdata_count_class_d(attributes, direction == kIODirectionOut);\n'
        '        }\n'
        '#endif\n'
        '        IOLockUnlock(gate);\n'
        '        completion->action(completion->target, completion->parameter, status, completed);\n'
        '        return kIOReturnSuccess;\n'
        '    }\n'
        '#endif\n'
        '    const uint64_t copied = direction == kIODirectionIn ?\n'
        '        buffer->writeBytes(0, address, bytes) : buffer->readBytes(0, address, bytes);\n'
        '    IOReturn plainStatus = copied == bytes ? kIOReturnSuccess : kIOReturnIOError;\n'
        '    uint64_t plainDone = copied;\n'
        '    if (plainStatus == kIOReturnSuccess && direction == kIODirectionOut) {\n'
        '        if (!persistAfterWriteLocked(block, count, address)) {\n'
        '            plainStatus = kIOReturnIOError;\n'
        '            plainDone = 0;\n'
        '        }\n'
        '    }\n'
        '    IOLockUnlock(gate);\n'
        '    completion->action(completion->target, completion->parameter, plainStatus, plainDone);',
    )
    src = src + '\n' + (HERE / 'IN2020DataPersist.inc').read_text()
    cpp_path = persist_dir / 'IN2020DataRamBlock.cpp'
    cpp_path.write_text(src)

    record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    new_obj = persist_dir / 'IN2020DataRamBlock.o'
    scope['run']('compile-r203-persist-ramdata', [flag for flag in flags if not flag.startswith('-W')] + [
        '-I', str(persist_dir),
        '-I', str(data_ram_dir),
        '-I', str(HERE),
        '-I', str(RAMBLOCK_DIR),
        '-I', str(scope['B']['TREE'] / 'build/storage-abi/include'),
        '-I', str(scope['source'] / 'bsd/kern'),
        '-I', str(scope['source'] / 'iokit/Kernel/arm'),
        '-DIN2020_PROTECTED_DATA=1',
        '-DIN2020_FACTORY_DATA_CLASSES=1',
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', cpp_path, '-o', new_obj,
    ], cwd)

    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'persist-ramdata-r203.json', dict(
        previous_object_sha256=scope['sha'](old_obj.read_bytes()),
        object_sha256=scope['sha'](new_obj.read_bytes()),
        overlay_header_sha256=scope['sha']((RAMBLOCK_DIR / 'PersistOverlay.h').read_bytes()),
        meta_header_sha256=scope['sha']((HERE / 'IN2020PersistMeta.h').read_bytes()),
        lazy_read=True,
        fua_write_through=True,
    ))


def compile_persist_protected_data_r203(scope):
    """Replace IN2020ProtectedData.o to use QSEE-derived hardware root & persist/resume sealed bank."""
    work, evidence = scope['w'], scope['E']
    old_obj = work / 'protected-data/IN2020ProtectedData.o'
    assert old_obj.is_file() and old_obj in scope['inputs'] and old_obj not in scope['compiled']

    prot_dir = work / 'protected-data-persist'
    prot_dir.mkdir()
    code = r'''/* SPDX-License-Identifier: BSD-2-Clause-Patent */
#include <sys/types.h>
#include <sys/errno.h>
#include <sys/random.h>
#include <sys/systm.h>
#include <kern/kalloc.h>
#include <libkern/crypto/sha2.h>
#include <string.h>
#include "kebab_file_keys.h"
#include "IN2020PersistMeta.h"

extern int kebab_aks_services_start(void);
extern bool in2020_persist_is_active(void);
extern bool in2020_persist_is_resumed(void);
extern bool in2020_persist_get_expected_bank_sha(uint8_t[32]);
extern void in2020_persist_record_bank_sha(const uint8_t[32]);
extern int in2020_ufs_store_read(uint64_t, uint32_t, void *);
extern int in2020_ufs_store_write(uint64_t, uint32_t, const void *);
extern int in2020_ufs_store_sync(void);

static bool in2020_hw_root_prepared;

void
in2020_protected_clear(void *buffer, size_t length)
{
    volatile uint8_t *bytes = buffer;
    while (length--) {
        *bytes++ = 0;
    }
}

int
in2020_protected_prepare_hw_root(const uint8_t secret[32], unsigned bytes)
{
    if (!secret || bytes != 32U) {
        return EINVAL;
    }
    const int error = kebab_file_keys_prepare(secret, bytes);
    if (!error) {
        in2020_hw_root_prepared = true;
    }
    return error;
}

static void
in2020_bank_sha256(const uint8_t *data, size_t len, uint8_t out[32])
{
    SHA256_CTX st;
    SHA256_Init(&st);
    SHA256_Update(&st, data, len);
    SHA256_Final(out, &st);
}

int
in2020_protected_data_start(const uint8_t container[16])
{
    /* The signed IN2020 OS carrier UUID. The caller already checked the carrier. */
    static const uint8_t system[16] = {
        0xda, 0xdd, 0x93, 0xf8, 0xdb, 0xbf, 0x4b, 0x17,
        0xa1, 0xdf, 0x0f, 0x11, 0xe6, 0x41, 0x72, 0xf7,
    };
    uint8_t *bank = kalloc_data(4096, Z_WAITOK | Z_ZERO);
    if (!bank) {
        return ENOMEM;
    }
    const bool persist = in2020_persist_is_active();
    const bool resumed = in2020_persist_is_resumed();
    int error = 0;

    if (persist) {
        if (!in2020_hw_root_prepared) {
            error = EAUTH;
        } else {
            error = kebab_file_keys_commit();
        }
    } else {
        uint8_t ephemeral_root[32];
        read_random(ephemeral_root, sizeof(ephemeral_root));
        error = kebab_file_keys_prepare(ephemeral_root, sizeof(ephemeral_root));
        in2020_protected_clear(ephemeral_root, sizeof(ephemeral_root));
        if (!error) {
            error = kebab_file_keys_commit();
        }
    }

    if (!error) {
        if (persist && resumed) {
            uint8_t expected_sha[32] = {0}, actual_sha[32] = {0};
            if (!in2020_persist_get_expected_bank_sha(expected_sha) ||
                !in2020_ufs_store_read(IN2020_PERSIST_BANK_BLK, 1U, bank)) {
                error = EIO;
            } else {
                in2020_bank_sha256(bank, 4096, actual_sha);
                if (memcmp(actual_sha, expected_sha, 32) != 0) {
                    error = EAUTH;
                } else {
                    printf("SMPERSIST203 BANK loaded=1 ufs_blk=%llu\n",
                        (unsigned long long)IN2020_PERSIST_BANK_BLK);
                }
            }
        } else {
            error = kebab_device_classbag_create(container, system, bank, 4096);
            if (!error && persist) {
                uint8_t bank_sha[32] = {0};
                in2020_bank_sha256(bank, 4096, bank_sha);
                if (!in2020_ufs_store_write(IN2020_PERSIST_BANK_BLK, 1U, bank) ||
                    !in2020_ufs_store_sync()) {
                    error = EIO;
                } else {
                    in2020_persist_record_bank_sha(bank_sha);
                    printf("SMPERSIST203 BANK saved=1 ufs_blk=%llu\n",
                        (unsigned long long)IN2020_PERSIST_BANK_BLK);
                }
            }
        }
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
    printf("SMPROT129 BACKEND errno=%d ready=%d ram_only=%d persist=%d resumed=%d\n",
        error, error == 0, persist ? 0 : 1, persist ? 1 : 0, resumed ? 1 : 0);
    if (error) {
        kebab_file_keys_cancel();
    }
    return error;
}
'''
    src_path = prot_dir / 'IN2020ProtectedData.c'
    src_path.write_text(code)

    record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    flags, cwd = scope['mb'].compile_flags(json.loads(record.read_text().strip().rstrip(',')))
    new_obj = prot_dir / 'IN2020ProtectedData.o'
    scope['run']('compile-r203-protected-persist', flags + [
        '-I', str(HERE),
        '-I', str(scope['source'] / 'bsd/kern'),
        '-Wno-everything',
        '-c', src_path, '-o', new_obj,
    ], cwd)
    scope['compiled'][old_obj] = new_obj
    scope['new'](evidence / 'protected-persist-r203.json', dict(
        previous_object_sha256=scope['sha'](old_obj.read_bytes()),
        object_sha256=scope['sha'](new_obj.read_bytes()),
        hw_root_from_qsee=True,
        bank_ufs_blk=393230,
    ))


def compile_smmu_audit_r203(scope):
    """Compile all 8 freestanding ArmSmmu4K C units + IN2020SmmuAudit.cpp into kernel."""
    work, evidence = scope['w'], scope['E']
    smmu_dir = work / 'arm-smmu-4k'
    smmu_dir.mkdir()

    c_record = scope['OBJ'] / 'bsd/DEVELOPMENT/kern_exec.o.json'
    c_flags, cwd = scope['mb'].compile_flags(json.loads(c_record.read_text().strip().rstrip(',')))
    c_flags_clean = [f for f in c_flags if not f.startswith('-W')]

    cpp_record = scope['OBJ'] / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json'
    cpp_flags, _ = scope['mb'].compile_flags(json.loads(cpp_record.read_text().strip().rstrip(',')))
    cpp_flags_clean = [f for f in cpp_flags if not f.startswith('-W')]

    unit_receipts = {}
    for name in SMMU_KIT_UNITS:
        src = SMMU_KIT / name
        assert src.is_file(), f'Missing ArmSmmu4K unit: {src}'
        obj = smmu_dir / (src.stem + '.o')
        scope['run'](f'compile-r203-{src.stem}', c_flags_clean + [
            '-I', str(SMMU_KIT),
            '-mgeneral-regs-only', '-Wno-everything',
            '-c', src, '-o', obj,
        ], cwd)
        scope['inputs'].append(obj)
        unit_receipts[name] = dict(
            source_sha256=scope['sha'](src.read_bytes()),
            object_sha256=scope['sha'](obj.read_bytes()),
        )

    audit_src = HERE / 'IN2020SmmuAudit.cpp'
    audit_obj = smmu_dir / 'IN2020SmmuAudit.o'
    scope['run']('compile-r203-smmu-audit', cpp_flags_clean + [
        '-I', str(SMMU_KIT),
        '-mgeneral-regs-only', '-Wno-everything',
        '-c', audit_src, '-o', audit_obj,
    ], cwd)
    scope['inputs'].append(audit_obj)

    scope['new'](evidence / 'arm-smmu-4k-r203.json', dict(
        kit_dir=str(SMMU_KIT),
        units=unit_receipts,
        audit_source_sha256=scope['sha'](audit_src.read_bytes()),
        audit_object_sha256=scope['sha'](audit_obj.read_bytes()),
        apps_smmu_base='0x15000000',
        kgsl_smmu_base='0x03da0000',
        dpu_stream_id='0x820',
        readonly_hardware_audit=True,
    ))


def configure(scope, *, stage=STAGE):
    original = (scope['source'] / migration.MACH).read_bytes()
    assert sha256(original).hexdigest() == migration.REFERENCE[migration.MACH]
    shell = SCREEN.parent.shell_source(original.decode())

    def mach_for_stage(source):
        source = once(
            source,
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN)) != TH_WAIT) return false;',
            '    if (!runnable && (thread->state & (TH_WAIT | TH_RUN | TH_TERMINATE | TH_TERMINATE2)) != TH_WAIT) return false;',
        )
        return source + '\n' + shell

    SCREEN.parent.reboot.configure(
        scope, stage=stage, defer_locks=True,
        bsd_transform=bsd_for_stage,
        mach_transform=mach_for_stage,
        adapter_transform=fastboot_cdc_persist_source,
    )

    orig_prelink = scope['prelink_command_transform']

    def hid_prelink_command(command, roots):
        roots.extend((r193.HID_BUNDLE, r193.HID_DRIVER_BUNDLE))
        return orig_prelink(command, roots)

    scope['prelink_command_transform'] = hid_prelink_command

    prev_build = scope['build_20h392_aes']

    def build_aes_keys_and_smmu(config):
        import compile_r138 as _c138
        orig_compile_aes = _c138.compile_aes

        def compile_aes_idempotent(sc, source_transform=None, glue_transform=None, key_selectors=(0,)):
            def combined_glue(text):
                if glue_transform is not None:
                    text = glue_transform(text)
                return idempotent_aes_glue(text)
            return orig_compile_aes(
                sc,
                source_transform=source_transform,
                glue_transform=combined_glue,
                key_selectors=key_selectors,
            )

        _c138.compile_aes = compile_aes_idempotent
        try:
            prev_build(config)
        finally:
            _c138.compile_aes = orig_compile_aes
        r194.compile_input_stack_r194(config)
        compile_smmu_audit_r203(config)

    scope['build_20h392_aes'] = build_aes_keys_and_smmu

    gop = scope['postprocess_gop']
    panel = (HERE / 'IN2020PanelSnapshot.inc').read_text()
    scope['postprocess_gop'] = lambda source: input_framebuffer_source(gop(source)) + '\n' + panel

    compile_ufs_persist_r203(scope)
    compile_persist_ramdata_r203(scope)
    compile_persist_protected_data_r203(scope)

    orig_adapt = r200._adapt_armcpu_for_edge
    r200._adapt_armcpu_for_edge = _adapt_armcpu_for_r203
    try:
        r200.compile_smp8_edge_objects(scope)
    finally:
        r200._adapt_armcpu_for_edge = orig_adapt

    r192.install_sandbox_grant_hook(scope)
    work_interval_r149.work_interval_source = r194.work_interval_ca_policy_source


def build_stage():
    assert EDGE_INC.is_dir() and (EDGE_INC / 'assym.s').is_file()
    with tempfile.TemporaryDirectory(prefix='r203-edge-pan-inc-', dir='/dev/shm') as tmp_inc:
        merged_inc = r202._prepare_merged_edge_pan_inc(Path(tmp_inc) / 'inc')
        subprocess.run = r202._make_wrapped_subprocess_run(merged_inc)
        try:
            SCREEN.base.build_restore(
                STAGE, partial(configure, stage=STAGE),
                launch_for_stage, SCREEN.base.cga.exit_source,
                restore_transform=restore_source,
                provider_transform=SCREEN.base.quiet.provider_source,
                nonce_transform=nonce_for_stage,
                data_bytes=DATA_BYTES, qualify_data=qualify,
            )
        finally:
            subprocess.run = r200._ORIG_SUBPROCESS_RUN


def package_stage():
    import runpy as _runpy
    from package_r127 import once as p_once
    from package_r132 import read_plan

    orig_run_path = _runpy.run_path

    def wrapped_run_path(path_name, *pargs, **kwargs):
        res = orig_run_path(path_name, *pargs, **kwargs)
        if Path(path_name).name == 'rebase_r116_startup.py':
            orig_special = res['special_sites']

            def special_sites_with_edge(natives, maps, segments):
                sites, calls = orig_special(natives, maps, segments)
                old_msr = r200._find_common_start_sctlr_msr(natives[0], maps[0], segments)
                new_msr = r200._find_common_start_sctlr_msr(natives[1], maps[1], segments)
                sites[old_msr] = new_msr
                sites[old_msr + 4] = new_msr + 4
                calls['common_start_sctlr_msr'] = dict(old=hex(old_msr), new=hex(new_msr))
                return sites, calls

            res = dict(res)
            res['special_sites'] = special_sites_with_edge
        return res

    revision = STAGE.split('-', 1)[0]
    previous_revision = PARENT.split('-', 1)[0]
    path = HERE / 'package_r118.py'
    recipe = path.read_text().replace('r118-systemos', STAGE)
    recipe = recipe.replace('/2026-11-19/' + STAGE, '/' + DATE + '/' + STAGE)
    recipe = recipe.replace('r118-', revision + '-').replace('r118base', revision + 'base')
    recipe = p_once(recipe, "PARENT = ROOT / 'evidence/r117-static-trust-cache'",
                    f"PARENT = ROOT / 'evidence/{PARENT}'")
    recipe = recipe.replace("read(PARENT / 'r117-", f"read(PARENT / '{previous_revision}-")
    recipe = recipe.replace("'build-tag=r117'", repr('build-tag=' + previous_revision))
    recipe = recipe.replace("'build-tag=r118'", repr(f'build-tag={revision} {PERSIST_BOOT_ARGS}'))
    recipe = recipe.replace("P['TRUST_SHA256']", "parent['static_trust_cache_sha256']")
    recipe = p_once(recipe, "b'SMEXEC116 RESULT'", ', '.join(map(repr, MARKERS)))
    recipe = p_once(recipe, "read(ROOT / 'evidence/r116-trust-cache/build/prelink.json')",
                    f"READ_PLAN(ROOT / 'evidence/{PARENT}/build/prelink.json')")
    recipe = p_once(recipe, "assert B['sha'](files[OWNER]) == binding['inputs']['owner_policy_sha256']",
                    "assert B['sha'](files[OWNER]) == parent['data_transport']['encoded_sha256']")
    recipe = p_once(recipe, "        nodes = READ(actual[ADT])",
                    """        nodes = READ(actual[ADT])
        assert {key: nodes['/defaults'][key]['hex'] for key in parent['adt_defaults']} == parent['adt_defaults']""")
    recipe = p_once(recipe, "changed_fat_files=list(updated),",
                    "changed_fat_files=list(updated), data_transport=parent['data_transport'],"
                    " adt_defaults=parent['adt_defaults'],")
    recipe = p_once(recipe, '        assert count == 14', '        assert count == 17')
    recipe = p_once(recipe, '        OUT.mkdir()', '        OUT.mkdir(parents=True)')
    recipe = p_once(recipe, '        tree = files[ADT]', '        tree = TREE_TRANSFORM(files[ADT])')
    recipe = p_once(recipe, '        count = 0\n', '        count = 0\n        added = {}\n')
    recipe = p_once(recipe, "            old_entry, = [row for row in old_plan['extents']",
                    """            name = entry['module']
            if name in ADDITIONAL:
                assert name not in added
                added[name] = B['sha'](BASE['at'](new_files[KERNEL], entry['va'], entry['size']))
                continue
            old_entry, = [row for row in old_plan['extents']""")
    recipe = p_once(recipe, '        assert count == 17', '        assert count == 17 and added == ADDITIONAL')
    recipe = p_once(recipe, '                       source_sha256=',
                    '                       additional_apple_executables=added,\n                       source_sha256=')
    _runpy.run_path = wrapped_run_path
    try:
        exec(compile(recipe, str(path), 'exec'), {
            '__file__': __file__, '__name__': '__main__',
            'ADDITIONAL': r193.ADDITIONAL_EXECUTABLES,
            'TREE_TRANSFORM': r190.chosen_adt,
            'READ_PLAN': read_plan,
        })
    finally:
        _runpy.run_path = orig_run_path


def verify_stage():
    from verify_r133 import BASE, B, P, V, read
    from verify_r152 import E, usb_controls
    from package_r151 import PROPERTY as CHOSEN_PROP, VALUE as CHOSEN_VAL

    active = E.parent / STAGE
    prior = E.parent / PARENT
    after = read(active / 'r203-delivery.json')
    before = read(prior / 'r185-delivery.json')
    binding = read(active / 'r203-software-binding.json')
    efi = read(active / 'efi-handoff.json')
    initializer = read(active / 'build/nonce-init-source.json')
    native_meta = read(active / 'build/native-build.json')['artifacts']
    prelink_plan = read(active / 'build/prelink.json')

    assert after['bytes'] < 0x6000000
    assert before['boot_args'].count('build-tag=r185') == 1
    expected_args = before['boot_args'].replace('build-tag=r185', f'build-tag=r203 {PERSIST_BOOT_ARGS}')
    assert after['boot_args'] == expected_args
    assert after['sha256'] == efi['source_image_sha256'] == binding['final_image_sha256']
    assert after['software_binding_sha256'] == B['sha'](P['PORT']['canonical'](binding))
    assert after['fat_readback_verified'] and after['apple_executables_unchanged'] == 17
    assert after['additional_apple_executables'] == r193.ADDITIONAL_EXECUTABLES
    assert r193.HID_BUNDLE in prelink_plan['components']
    assert r193.HID_DRIVER_BUNDLE in prelink_plan['codeless_components']
    assert prelink_plan['original_executable_sha256'][r193.HID_BUNDLE] == r193.HID_EXEC_SHA
    assert after['data_transport'] == before['data_transport']
    assert efi['ramdisk_data_sha256'] == after['data_transport']['data_sha256']
    assert efi['trust_cache_sha256'] == before['static_trust_cache_sha256']
    assert after['adt_defaults'] == efi['adt_defaults'] == before['adt_defaults']
    assert efi['adt_chosen'] == {CHOSEN_PROP: CHOSEN_VAL}
    assert initializer['cdc_init_archive_sha256'] == native_meta['module']['sha256']
    assert (active / 'build/parsekernel.txt').read_text().rstrip().endswith('rc=0')

    adt, config, kernel = P['PORT']['ADT'], '::/EFI/UniXNU/unixnu.toml', P['KERNEL']
    changed = {adt, config, kernel}
    assert set(after['changed_fat_files']) == changed

    with tempfile.TemporaryDirectory(prefix='r203-verify-', dir='/dev/shm') as directory:
        work = Path(directory)
        controls = usb_controls(work)
        old_parts, old = BASE['image_files'](before, work, 'r185.fat')
        new_parts, new = BASE['image_files'](after, work, 'r203.fat')
        assert all(new_parts[key] == old_parts[key] for key in ('blob', 'shim', 'fd', 'dtb'))
        assert new.keys() == old.keys()
        assert all(new[key] == old[key] for key in old.keys() - changed)
        assert B['sha'](new[kernel]) == after['kernel_sha256'] != before['kernel_sha256']
        assert new[config] == old[config].replace(before['boot_args'].encode(), expected_args.encode())

        expected_adt = r190.chosen_adt(old[adt])
        chosen = BASE['PORT']['READ_NODES'](new[adt])['/chosen']
        expected_chosen = BASE['PORT']['READ_NODES'](expected_adt)['/chosen']
        offset = expected_chosen['boot-manifest-hash']['value_offset']
        manifest = sha384(P['PORT']['canonical'](binding['inputs'])).digest()
        expected_adt = expected_adt[:offset] + manifest + expected_adt[offset + len(manifest):]
        assert new[adt] == expected_adt
        assert chosen[CHOSEN_PROP]['hex'] == CHOSEN_VAL
        for key, value in r190.CHOSEN_PROPERTIES:
            assert chosen[key]['hex'] == value.hex()
        assert B['sha'](new[adt]) == after['adt_sha256'] == binding['final_adt_sha256']
        assert all(item in new[kernel] for item in MARKERS)
        for bad in (b'BKNoWatchdogs', b'FBLaunchWatchdogExceptions', b'SBDontLockEver', b'SBDontLockAfterCrash'):
            assert bad not in new[kernel], f'Forbidden string found in kernel: {bad!r}'
        aes_result = verify_aes(new[kernel], new[config], 'r203')

        hid_ext, = [row for row in prelink_plan['extents'] if row['module'] == r193.HID_BUNDLE and row['segment'] == '__TEXT_EXEC']
        assert sha256(BASE['at'](new[kernel], hid_ext['va'], hid_ext['size'])).hexdigest() == r193.HID_EXEC_SHA

        native = work / 'native'
        V['native_file'](after, native)
        raw_native = native.read_bytes()
        kbytes = new[kernel]

        # Preserve all r202 native-4K + 8-core Edge + native ARM PAN invariants!
        cs_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=common_start', str(native)],
            text=True,
        )
        assert 'add\tx0, x25, #0x1, lsl #12' in cs_disasm
        assert '#0x4, lsl #12' not in cs_disasm
        assert 'mov\tx0, #0x4000' not in cs_disasm and 'mov\tw1, #0xf0' not in cs_disasm

        avm_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_arm_vm_init', str(native)],
            text=True,
        )
        assert 'mov\tx9, #0x100000001' in avm_disasm and 'eor\tx9, x9, #0x380000000' in avm_disasm
        assert '#0x180000000' not in avm_disasm

        rv_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_reset_vector', str(native)],
            text=True,
        )
        assert 'and\tx0, x15, #0xffff' in rv_disasm
        assert 'and\tx0, x15, #0xff\n' not in rv_disasm

        copyin_disasm = subprocess.check_output(
            ['/usr/bin/llvm-objdump', '-d', '--disassemble-symbols=_copyin', str(native)],
            text=True,
        )
        assert 'msr\tPAN, #0x0' in copyin_disasm and 'msr\tPAN, #0x1' in copyin_disasm, \
            f'_copyin missing native ARM PAN toggle!\n{copyin_disasm}'

        for caller, targets in {
            '_in2020_usb_start_log_worker': ('_kernel_thread_start',),
            '_in2020_usb_log_worker': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_qcom_usb_debug_poll'),
            '_in2020_nonce_restore': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_in2020_nonce_restore_on_master'),
            '_fastboot_cdc_worker': ('_cpu_to_processor', '_thread_bind', '_thread_block', '_in2020_ufs_store_sync', '_kebab_reboot_fastboot'),
            '_in2020_smmu_audit_boot': ('_ArmSmmu4KBuild', '_ArmSmmu4KEncodeContext', '_ArmSmmu4KValidateContextReadback',
                                        '_ArmSmmu4KBindTableMemory', '_ArmSmmu4KAuditDeclaredContext',
                                        '_ArmSmmu4KLivePrepare', '_ArmSmmu4KLiveAudit', '_ArmSmmu4KBindMmio'),
            '_in2020_protected_data_start': ('_kebab_file_keys_commit', '_kebab_device_classbag_create',
                                             '_kebab_device_classbag_open', '_in2020_ufs_store_read', '_in2020_ufs_store_write'),
            '_in2020_persist_commit': ('_in2020_ufs_store_gpt_check', '_in2020_ufs_store_write', '_in2020_ufs_store_sync'),
            '__ZN6ArmCpu15finishSecondaryEv': ('_ml_processor_register',),
        }.items():
            sites = V['branch_sites'](native, caller, include_tail=True)
            for target in targets:
                assert sites.get(target), (caller, target, sorted(sites))
                assert all(BASE['at'](kbytes, a, 4) == BASE['at'](raw_native, a, 4) for a in sites[target])

        EXPECTED_AMP_EDGE_STARTUPS = {
            (1, 0, '_kernel_startup_tunable_init', '___startup_TUNABLES_spec_vm_compressor_ebound'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_idle_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_pcores_preempt_immediate_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_count'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_deferred_ipi'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_amp_spill_steal'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_migrate_ipi_immediate'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_bg'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_edge_restrict_ut'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_task_set_cluster_type'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_id'),
            (15, 1, '_sysctl_register_oid_early', '_sysctl__kern_sched_thread_bind_cluster_type'),
        }
        import re as _re
        import desktop_r180 as _d180
        orig_startup_shape = _d180.startup_shape

        def amp_edge_normalized_shape(path):
            shape = orig_startup_shape(path)
            if path == native:
                for rec in EXPECTED_AMP_EDGE_STARTUPS:
                    assert shape[rec] == 1, f'Missing expected AMP/Edge startup record: {rec}'
                    del shape[rec]
            from collections import Counter
            norm = Counter()
            for (phase, rank, call, arg), cnt in shape.items():
                if call == '___zone_site_register' and arg is not None:
                    arg = _re.sub(r'\.site\.\d+$', '.site', arg)
                norm[phase, rank, call, arg] += cnt
            return norm

        _d180.startup_shape = amp_edge_normalized_shape
        try:
            parent.verify(active, work, native, kbytes)
        finally:
            _d180.startup_shape = orig_startup_shape

        nm_out = subprocess.check_output(['/usr/bin/llvm-nm', native], text=True)
        for sym in (
            '_ArmSmmu4KBuild',
            '_ArmSmmu4KAuditDeclaredContext',
            '_ArmSmmu4KEncodeContext',
            '_ArmSmmu4KLivePrepare',
            '_ArmSmmu4KBindMmio',
            '_ArmSmmu4KProgramDisabledContext',
            '_ArmSmmu4KCheckFaultedStreams',
            '_ArmSmmu4KBindTableMemory',
            '_in2020_smmu_audit_boot',
            '_in2020_ufs_store_open',
            '_in2020_ufs_store_read',
            '_in2020_ufs_store_write',
            '_in2020_ufs_store_sync',
            '_in2020_ufs_store_gpt_check',
            '_in2020_persist_commit',
            '_in2020_persist_is_resumed',
            '_in2020_protected_prepare_hw_root',
            '_sched_edge_dispatch',
            '_in2020_usb_log_worker',
        ):
            assert sym in nm_out, f'Missing expected symbol: {sym}'

        P['write_json'](active / 'smmu-persist-r203-checks.json', dict(
            kernel_sha256=B['sha'](kbytes),
            boot_args=PERSIST_BOOT_ARGS,
            arm_smmu_4k_units=list(SMMU_KIT_UNITS),
            ufs_store_first='0x039647cd',
            ufs_store_end_exclusive='0x039c47dd',
            ipados17_store_first='0x039c47dd',
            disjoint_from_ipados17=True,
            native_arm_pan_in_copyin=True,
            max_cpus=8,
            max_cpu_clusters=2,
            watchdog_intact=True,
            migration_retained=True,
            runtime_qualified=False,
        ))

    P['write_json'](active / 'host-result.json', dict(
        passed=True,
        image_sha256=after['sha256'],
        kernel_sha256=after['kernel_sha256'],
        changed_fat_files=after['changed_fat_files'],
        private_cdc_controls=controls,
        aes_boot_tag_check=aes_result,
        efi_handoff_verified=True,
        hardware_tested=False,
    ))
    print('r203 host verification passed:', after['sha256'])


if __name__ == '__main__':
    actions = {
        'build': build_stage,
        'package': package_stage,
        'efi': partial(DATA.efi, STAGE),
        'verify': verify_stage,
        'finish': partial(
            finalize, STAGE, 'r197-in2020-power-fix',
            ('r185-qsee-dma', 'r202-sm8250-smp8-edge-4k', STAGE),
            output_date=DATE,
        ),
    }
    action, = sys.argv[1:]
    actions[action]()
