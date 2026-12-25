/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef uint32_t dev_t;
typedef uint64_t vm_size_t;
typedef int64_t off_t;
typedef void *vfs_context_t;
#define NODEV UINT32_MAX
#define NULLVP NULL
#define MNT_RDONLY 1
#define VNODE_LOOKUP_NOFOLLOW 1
#define CS_VALID 1
#define os_atomic_load(pointer, order) (*(pointer))

struct mock_statfs { const char *f_fstypename; };
struct node;
typedef struct mount {
    unsigned flags;
    struct mock_statfs stat;
    struct node *device;
} *mount_t;
typedef struct node {
    int type;
    mount_t mount;
    struct node *parent;
    dev_t device;
    const char *name;
    off_t size;
} *vnode_t;
struct cs_blob {
    unsigned int csb_flags;
    off_t csb_base_offset;
    unsigned int csb_hash_pageshift;
    const uint8_t *csb_native4k_hashes;
    vm_size_t csb_native4k_hash_count;
    uint8_t csb_cdhash[20];
};

static struct node osdev, cachedev, root, directory, cachefile, other;
static struct mount os, cache;
static struct cs_blob signature;
static bool enforcement, authorized, has_signature, directory_found;
static unsigned int references;
static vnode_t rootvnode = &root;
dev_t in2020_systemos_carrier_device;
volatile uint32_t in2020_native_owner_accepted;
volatile uint32_t in2020_native_root_selected;
volatile uint32_t in2020_native_root_mounted;
volatile int in2020_native_root_auth_error;

#include "IN2020CacheCarrierMembers.h"

static vnode_t vfs_devvp(mount_t mount) {
    if (mount->device) {
        ++references;
    }
    return mount->device;
}
static dev_t vnode_specrdev(vnode_t vp) { return vp->device; }
static void vnode_put(vnode_t vp) { assert(vp && references); --references; }
static bool cs_system_enforcement(void) { return enforcement; }
static bool vnode_isreg(vnode_t vp) { return vp->type == 1; }
static bool vnode_isdir(vnode_t vp) { return vp->type == 2; }
static mount_t vnode_mount(vnode_t vp) { return vp->mount; }
static unsigned vfs_flags(mount_t mount) { return mount->flags; }
static const struct mock_statfs *vfs_statfs(mount_t mount) { return &mount->stat; }
static vfs_context_t vfs_context_current(void) { return NULL; }
static int vnode_lookup(const char *p, int flags, vnode_t *vp, vfs_context_t ctx) {
    assert(!ctx && flags == VNODE_LOOKUP_NOFOLLOW);
    assert(strcmp(p, IN2020_CARRIER_DIRECTORY_PATH) == 0);
    if (!directory_found) {
        return 2;
    }
    ++references;
    *vp = &directory;
    return 0;
}
static vnode_t vnode_parent(vnode_t vp) { return vp->parent; }
static const char *vnode_getname(vnode_t vp) {
    if (vp->name) {
        ++references;
    }
    return vp->name;
}
static void vnode_putname(const char *name) { assert(name && references); --references; }
static int vnode_size(vnode_t vp, off_t *length, vfs_context_t ctx) {
    assert(!ctx);
    *length = vp->size;
    return 0;
}
static struct cs_blob *csvnode_get_blob(vnode_t vp, off_t offset) {
    assert(vp == &cachefile && offset == 0);
    return has_signature ? &signature : NULL;
}
uint32_t smufs_owner_root_accept(uint32_t selected, uint32_t mounted, uint32_t ro, int32_t error) {
    return authorized && selected == mounted && ro == 1 && error == 80;
}

#include "IN2020CacheCarrier.h"

static void seed(unsigned int index) {
    const struct in2020_carrier_member *member = &in2020_carrier_members[index];
    osdev = (struct node){ .device = 1 };
    cachedev = (struct node){ .device = 2 };
    os = (struct mount){ MNT_RDONLY, {"apfs"}, &osdev };
    cache = (struct mount){ MNT_RDONLY, {"apfs"}, &cachedev };
    root = (struct node){ .type = 2, .mount = &os };
    directory = (struct node){ .type = 2, .mount = &cache };
    cachefile = (struct node){ .type = 1, .mount = &cache, .parent = &directory,
        .name = member->name, .size = member->bytes };
    signature = (struct cs_blob){ .csb_flags = CS_VALID, .csb_hash_pageshift = 14,
        .csb_native4k_hashes = member->cdhash, .csb_native4k_hash_count = member->signed_bytes / 4096 };
    memcpy(signature.csb_cdhash, member->cdhash, sizeof(signature.csb_cdhash));
    in2020_systemos_carrier_device = 2;
    in2020_native_root_selected = in2020_native_root_mounted = in2020_native_owner_accepted = 1;
    in2020_native_root_auth_error = 80;
    enforcement = authorized = has_signature = directory_found = true;
}

static void check(enum in2020_cache_carrier_result expected, vnode_t process_root, bool driverkit) {
    assert(in2020_carrier_check(process_root, &cachefile, driverkit) == expected);
    assert(references == 0);
}

#define DENY(change, reason) do { seed(0); change; check(reason, &root, false); } while (0)

int main(void) {
    const unsigned int count = sizeof(in2020_carrier_members) / sizeof(in2020_carrier_members[0]);
    assert(count == 43);
    for (unsigned int i = 0; i < count; ++i) {
        seed(i);
        check(IN2020_CARRIER_OK, &root, false);
    }
    check(IN2020_CARRIER_ROOT, &other, false);
    check(IN2020_CARRIER_NOT_READY, &root, true);
    DENY(enforcement = false, IN2020_CARRIER_NOT_READY);
    DENY(in2020_systemos_carrier_device = NODEV, IN2020_CARRIER_NOT_READY);
    DENY(in2020_native_owner_accepted = 0, IN2020_CARRIER_NOT_READY);
    DENY(cache.flags = 0, IN2020_CARRIER_MOUNT);
    DENY(os.flags = 0, IN2020_CARRIER_MOUNT);
    DENY(cache.stat.f_fstypename = "unionfs", IN2020_CARRIER_MOUNT);
    DENY(cachedev.device = 3, IN2020_CARRIER_DEVICE);
    DENY(osdev.device = 3, IN2020_CARRIER_DEVICE);
    DENY(authorized = false, IN2020_CARRIER_DEVICE);
    DENY(directory_found = false, IN2020_CARRIER_DIRECTORY);
    DENY(cachefile.parent = &other, IN2020_CARRIER_DIRECTORY);
    DENY(cachefile.name = "dyld_shared_cache_unrelated", IN2020_CARRIER_FILE);
    DENY(++cachefile.size, IN2020_CARRIER_FILE);
    DENY(has_signature = false, IN2020_CARRIER_SIGNATURE);
    DENY(signature.csb_flags = 0, IN2020_CARRIER_SIGNATURE);
    DENY(signature.csb_base_offset = 4096, IN2020_CARRIER_SIGNATURE);
    DENY(signature.csb_hash_pageshift = 12, IN2020_CARRIER_SIGNATURE);
    DENY(signature.csb_native4k_hashes = NULL, IN2020_CARRIER_SIGNATURE);
    DENY(--signature.csb_native4k_hash_count, IN2020_CARRIER_SIGNATURE);
    DENY(signature.csb_cdhash[0] ^= 1, IN2020_CARRIER_SIGNATURE);
    puts("43 donor members accepted; 22 rejected cases and vnode reference balance passed");
}
