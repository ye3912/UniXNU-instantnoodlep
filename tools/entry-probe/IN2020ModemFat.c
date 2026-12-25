/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Order 6a/6b (r217): Read-only FAT16/FAT32 firmware reader over UFS modem_a / modem_b / bluetooth_a.
 * Zero writes to UFS; provides modem.ls diagnostics, file read, and prefix search (e.g. bdwlan*). */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <IOKit/IOLib.h>
#include <kern/locks.h>
#include <libkern/libkern.h>
#include "FatVolume.h"

extern int native_ufs_part_find(const char *name, uint32_t *lun, uint64_t *first, uint64_t *blocks);
extern int native_ufs_part_read(uint32_t lun, uint64_t lba, uint32_t blocks, void *dst);
extern void in2020_ufs_list_parts(void);

struct in2020_part_ctx {
    uint32_t lun;
    uint64_t first;
    uint64_t blocks;
    uint64_t cached_lba;
    uint8_t block[4096];
    char name[24];
};

static struct in2020_part_ctx *g_modem_part;
static FatVolume *g_modem_vol;
static lck_grp_t *g_modem_lck_grp;
static lck_mtx_t *g_modem_mtx;

static void
modem_lock(void)
{
    if (!g_modem_mtx) {
        g_modem_lck_grp = lck_grp_alloc_init("in2020-modem-fat", LCK_GRP_ATTR_NULL);
        if (g_modem_lck_grp) {
            g_modem_mtx = lck_mtx_alloc_init(g_modem_lck_grp, LCK_ATTR_NULL);
        }
    }
    if (g_modem_mtx) lck_mtx_lock(g_modem_mtx);
}

static void
modem_unlock(void)
{
    if (g_modem_mtx) lck_mtx_unlock(g_modem_mtx);
}

static int
part_byte_read(void *context, uint64_t offset, void *to, size_t length)
{
    struct in2020_part_ctx *p = (struct in2020_part_ctx *)context;
    uint8_t *out = (uint8_t *)to;
    while (length) {
        const uint64_t lba = offset / 4096ULL;
        const size_t within = (size_t)(offset % 4096ULL);
        if (lba >= p->blocks) return EIO;
        if (!within && length >= 4096) {
            uint32_t n = (uint32_t)(length / 4096);
            if (n > 64) n = 64;
            if (lba + n > p->blocks) n = (uint32_t)(p->blocks - lba);
            if (!native_ufs_part_read(p->lun, p->first + lba, n, out)) return EIO;
            out += (size_t)n * 4096;
            offset += (uint64_t)n * 4096;
            length -= (size_t)n * 4096;
            continue;
        }
        if (p->cached_lba != lba) {
            p->cached_lba = UINT64_MAX;
            if (!native_ufs_part_read(p->lun, p->first + lba, 1, p->block)) return EIO;
            p->cached_lba = lba;
        }
        const size_t avail = 4096 - within;
        const size_t take = avail < length ? avail : length;
        memcpy(out, p->block + within, take);
        out += take;
        offset += take;
        length -= take;
    }
    return 0;
}

static int
mount_modem_locked(void)
{
    if (g_modem_vol) return 0;
    static const char *const kNames[] = {"modem_a", "modem_b"};
    struct in2020_part_ctx *p = (struct in2020_part_ctx *)IOMalloc(sizeof(*p));
    FatVolume *v = (FatVolume *)IOMalloc(sizeof(*v));
    if (!p || !v) {
        if (p) IOFree(p, sizeof(*p));
        if (v) IOFree(v, sizeof(*v));
        return ENOMEM;
    }
    memset(p, 0, sizeof(*p));
    memset(v, 0, sizeof(*v));
    int rc = ENOENT;
    for (unsigned i = 0; i < 2; ++i) {
        uint32_t lun = 0;
        uint64_t first = 0, blocks = 0;
        if (!native_ufs_part_find(kNames[i], &lun, &first, &blocks)) {
            rc = ENXIO;
            continue;
        }
        p->lun = lun;
        p->first = first;
        p->blocks = blocks;
        p->cached_lba = UINT64_MAX;
        strlcpy(p->name, kNames[i], sizeof(p->name));
        int mrc = fat_mount(v, blocks * 4096ULL, part_byte_read, p);
        if (mrc == FatOk) {
            rc = 0;
            printf("SMMODEM217 MOUNT part=%s lun=%u first=0x%llx blocks=%llu fat=%u cluster=%u\n",
                   p->name, p->lun, (unsigned long long)p->first,
                   (unsigned long long)p->blocks, v->fat32 ? 32 : 16, v->cluster_bytes);
            break;
        }
        printf("SMMODEM217 MOUNT_FAIL part=%s rc=%d\n", kNames[i], mrc);
        rc = EFTYPE;
    }
    if (rc) {
        IOFree(p, sizeof(*p));
        IOFree(v, sizeof(*v));
        return rc;
    }
    g_modem_part = p;
    g_modem_vol = v;
    return 0;
}

int
in2020_modem_mount(void)
{
    modem_lock();
    int rc = mount_modem_locked();
    modem_unlock();
    return rc;
}

int
in2020_modem_read_file(const char *path, uint8_t **out_data, size_t *out_size)
{
    if (!path || !out_data || !out_size) return EINVAL;
    *out_data = NULL;
    *out_size = 0;
    modem_lock();
    int rc = mount_modem_locked();
    if (rc) {
        modem_unlock();
        return rc;
    }
    FatFile f;
    int frc = fat_open(g_modem_vol, path, &f);
    if (frc != FatOk) {
        modem_unlock();
        return (frc == FatNotFound) ? ENOENT : EIO;
    }
    if (f.directory || f.size == 0 || f.size > 32u * 1024u * 1024u) {
        modem_unlock();
        return EINVAL;
    }
    uint8_t *buf = (uint8_t *)IOMalloc(f.size);
    if (!buf) {
        modem_unlock();
        return ENOMEM;
    }
    frc = fat_read(g_modem_vol, &f, 0, buf, f.size);
    modem_unlock();
    if (frc != FatOk) {
        IOFree(buf, f.size);
        return EIO;
    }
    *out_data = buf;
    *out_size = f.size;
    return 0;
}

/* Helpers to enumerate a FAT directory read-only (for modem.ls and bdwlan* discovery). */
static uint16_t m_le16(const uint8_t *p) { return (uint16_t)p[0] | ((uint16_t)p[1] << 8); }
static uint32_t m_le32(const uint8_t *p) { return (uint32_t)m_le16(p) | ((uint32_t)m_le16(p + 2) << 16); }
static char m_lower(char c) { return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c; }

static int
fat_next_cluster(FatVolume *v, uint32_t cluster, uint32_t *next)
{
    const uint64_t at = v->fat_offset + (uint64_t)cluster * (v->fat32 ? 4u : 2u);
    const uint64_t sec = at / v->sector_bytes;
    if (sec != v->cached_sector) {
        v->cached_sector = UINT64_MAX;
        if (v->read(v->context, sec * v->sector_bytes, v->sector, v->sector_bytes)) return FatReadError;
        v->cached_sector = sec;
    }
    const uint8_t *e = v->sector + (at % v->sector_bytes);
    *next = v->fat32 ? (m_le32(e) & 0x0fffffffu) : m_le16(e);
    return FatOk;
}

static void
decode_short_name(const uint8_t d[11], char out[16])
{
    unsigned pos = 0;
    unsigned baseEnd = 8;
    while (baseEnd > 0 && d[baseEnd - 1] == ' ') --baseEnd;
    for (unsigned i = 0; i < baseEnd; ++i) out[pos++] = m_lower((char)d[i]);
    unsigned extEnd = 3;
    while (extEnd > 0 && d[8 + extEnd - 1] == ' ') --extEnd;
    if (extEnd > 0) {
        out[pos++] = '.';
        for (unsigned i = 0; i < extEnd; ++i) out[pos++] = m_lower((char)d[8 + i]);
    }
    out[pos] = '\0';
}

typedef int (*in2020_dir_cb)(const char *name, uint32_t size, int is_dir, void *ctx);

static int
walk_fat_dir_locked(FatVolume *v, const char *dir_path, in2020_dir_cb cb, void *ctx)
{
    uint32_t cluster = 0;
    int fixed = 0;
    if (!dir_path || !*dir_path || (dir_path[0] == '/' && dir_path[1] == '\0')) {
        if (v->fat32) { cluster = v->root_cluster; fixed = 0; }
        else { cluster = 0; fixed = 1; }
    } else {
        FatFile dir;
        int rc = fat_open(v, dir_path, &dir);
        if (rc != FatOk) return rc;
        if (!dir.directory) return FatNotDirectory;
        cluster = dir.first_cluster;
        fixed = 0;
    }

    static const uint8_t lfn_slots[13] = {1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30};
    uint16_t lfn_buf[260];
    uint8_t lfn_valid = 0, lfn_next = 0, lfn_sum = 0, lfn_cnt = 0;
    uint8_t chunk[512];

    uint64_t at = fixed ? v->root_offset : 0;
    uint64_t left = fixed ? (uint64_t)v->root_entries * 32ULL : 0;
    for (uint32_t walked = 0;;) {
        if (!fixed) {
            if (cluster < 2 || cluster - 2 >= v->clusters || walked++ > v->clusters) return FatOk;
            at = v->data_offset + (uint64_t)(cluster - 2) * v->cluster_bytes;
            left = v->cluster_bytes;
        }
        while (left) {
            const size_t n = left < sizeof(chunk) ? (size_t)left : sizeof(chunk);
            if (v->read(v->context, at, chunk, n)) return FatReadError;
            for (size_t e = 0; e + 32 <= n; e += 32) {
                const uint8_t *d = chunk + e;
                if (d[0] == 0x00) return FatOk;
                if (d[0] == 0xe5) { lfn_valid = 0; continue; }
                if ((d[11] & 0x3f) == 0x0f) {
                    unsigned seq = d[0] & 0x1f;
                    if (d[0] & 0x40) {
                        lfn_valid = (seq >= 1 && seq <= 20);
                        lfn_cnt = (uint8_t)seq;
                        lfn_sum = d[13];
                    } else if (!lfn_valid || seq != (unsigned)(lfn_next - 1u) || d[13] != lfn_sum) {
                        lfn_valid = 0;
                    }
                    if (lfn_valid) {
                        lfn_next = (uint8_t)seq;
                        for (unsigned k = 0; k < 13; ++k) lfn_buf[(seq - 1) * 13 + k] = m_le16(d + lfn_slots[k]);
                    }
                    continue;
                }
                if (d[11] & 0x08) { lfn_valid = 0; continue; }
                char name[128];
                uint8_t sum = 0;
                for (unsigned i = 0; i < 11; ++i) sum = (uint8_t)(((sum & 1) << 7) + (sum >> 1) + d[i]);
                if (lfn_valid && lfn_next == 1 && sum == lfn_sum) {
                    unsigned pos = 0;
                    for (unsigned i = 0; i < (unsigned)lfn_cnt * 13u && pos < sizeof(name) - 1; ++i) {
                        if (lfn_buf[i] == 0 || lfn_buf[i] == 0xffff) break;
                        name[pos++] = lfn_buf[i] < 0x80 ? (char)lfn_buf[i] : '?';
                    }
                    name[pos] = '\0';
                } else {
                    decode_short_name(d, name);
                }
                lfn_valid = 0;
                if (name[0] == '.' && (name[1] == '\0' || (name[1] == '.' && name[2] == '\0'))) continue;
                const uint32_t sz = m_le32(d + 28);
                const int is_dir = (d[11] & 0x10) != 0;
                if (cb(name, sz, is_dir, ctx) != 0) return FatOk;
            }
            at += n;
            left -= n;
        }
        if (fixed) return FatOk;
        uint32_t next = 0;
        if (fat_next_cluster(v, cluster, &next) != FatOk) return FatReadError;
        if (next < 2 || next - 2 >= v->clusters) return FatOk;
        cluster = next;
    }
}

struct prefix_search_ctx {
    const char *prefix;
    size_t prefix_len;
    char *out_name;
    size_t out_cap;
    int found;
};

static int
prefix_cb(const char *name, uint32_t size, int is_dir, void *vctx)
{
    struct prefix_search_ctx *c = (struct prefix_search_ctx *)vctx;
    if (is_dir || size == 0) return 0;
    for (size_t i = 0; i < c->prefix_len; ++i) {
        if (!name[i] || m_lower(name[i]) != m_lower(c->prefix[i])) return 0;
    }
    strlcpy(c->out_name, name, c->out_cap);
    c->found = 1;
    return 1;
}

int
in2020_modem_find_prefix(const char *dir_path, const char *prefix, char *out_name, size_t out_cap)
{
    if (!dir_path || !prefix || !out_name || !out_cap) return 0;
    modem_lock();
    if (mount_modem_locked() != 0) {
        modem_unlock();
        return 0;
    }
    struct prefix_search_ctx c = {prefix, strlen(prefix), out_name, out_cap, 0};
    (void)walk_fat_dir_locked(g_modem_vol, dir_path, prefix_cb, &c);
    modem_unlock();
    return c.found;
}

struct ls_ctx {
    const char *tag;
    unsigned count;
    unsigned limit;
};

static int
ls_cb(const char *name, uint32_t size, int is_dir, void *vctx)
{
    struct ls_ctx *c = (struct ls_ctx *)vctx;
    if (c->count < c->limit) {
        printf("SMMODEM217 LS dir=%s name=%s%s size=%u\n",
               c->tag, name, is_dir ? "/" : "", size);
    }
    c->count++;
    return 0;
}

void
in2020_modem_ls_print(void)
{
    in2020_ufs_list_parts();
    modem_lock();
    int rc = mount_modem_locked();
    if (rc != 0) {
        printf("SMMODEM217 LS mount_err=%d\n", rc);
        modem_unlock();
        return;
    }
    struct ls_ctx root = {"/", 0, 24};
    (void)walk_fat_dir_locked(g_modem_vol, "/", ls_cb, &root);
    printf("SMMODEM217 LS_DONE dir=/ total=%u\n", root.count);

    struct ls_ctx img = {"image", 0, 48};
    (void)walk_fat_dir_locked(g_modem_vol, "image", ls_cb, &img);
    printf("SMMODEM217 LS_DONE dir=image total=%u\n", img.count);

    struct ls_ctx qca = {"image/qca6390", 0, 32};
    (void)walk_fat_dir_locked(g_modem_vol, "image/qca6390", ls_cb, &qca);
    printf("SMMODEM217 LS_DONE dir=image/qca6390 total=%u\n", qca.count);
    modem_unlock();
}
