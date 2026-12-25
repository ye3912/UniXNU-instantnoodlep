/* Run the actual activation guard with controlled mount and AKS responses. */
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/types.h>

#define EAUTH 80
typedef void *mount_t;
typedef void *vfs_context_t;
struct vfs_attr {
    uint8_t f_uuid[16];
    bool supported;
};
#define VFSATTR_INIT(a) memset((a), 0, sizeof(*(a)))
#define VFSATTR_WANTED(a, field) ((void)(a))
#define VFSATTR_IS_SUPPORTED(a, field) ((a)->supported)

static const uint8_t expected[16] = {0x61, 0x70, 0x66, 0x73, 0x75, 0x75, 0x69, 0x64,
    0, 0x40, 0x76, 0x6f, 0x6c, 0x75, 0x6d, 1};
static unsigned calls;
static int vfs_error, aks_status;
static bool mismatched, capable = true;

bool in2020_ramdata_factory_identity(dev_t device, uint8_t uuid[16])
{
    if (device != 10) return false;
    memcpy(uuid, expected, sizeof(expected));
    return true;
}

int vfs_getattr(mount_t volume, struct vfs_attr *attr, vfs_context_t context)
{
    (void)volume;
    (void)context;
    attr->supported = !vfs_error;
    memcpy(attr->f_uuid, expected, sizeof(expected));
    if (mismatched) attr->f_uuid[0] ^= 1;
    return vfs_error;
}

int kebab_volume_factory_activate(const uint8_t uuid[16])
{
    assert(memcmp(uuid, expected, sizeof(expected)) == 0);
    ++calls;
    return aks_status;
}

bool kebab_volume_class_available(const uint8_t uuid[16], uint32_t cls)
{
    assert(memcmp(uuid, expected, sizeof(expected)) == 0);
    return cls == 3 || (cls == 4 && capable);
}

#include "IN2020FactoryMount.h"

int main(void)
{
    assert(in2020_factory_classes(NULL, 1, NULL) == EAUTH && calls == 0);
    mismatched = true;
    assert(in2020_factory_classes(NULL, 10, NULL) == EAUTH && calls == 0);
    mismatched = false;
    vfs_error = EIO;
    assert(in2020_factory_classes(NULL, 10, NULL) == EAUTH && calls == 0);
    vfs_error = 0;
    aks_status = EAGAIN;
    assert(in2020_factory_classes(NULL, 10, NULL) == EAUTH && calls == 1);
    aks_status = 0;
    capable = false;
    assert(in2020_factory_classes(NULL, 10, NULL) == EAUTH && calls == 2);
    capable = true;
    assert(in2020_factory_classes(NULL, 10, NULL) == 0 && calls == 3);
    vfs_error = ENOTSUP;
    assert(in2020_factory_classes(NULL, 10, NULL) == 0 && calls == 4);
    puts("factory mount controls passed");
    return 0;
}
