/* SPDX-License-Identifier: BSD-2-Clause-Patent */
/* Use the original mount and actual RAM volume identity to scope C/D keys. */
extern bool in2020_ramdata_factory_identity(dev_t, uint8_t[16]);
extern uint64_t in2020_ramdata_class_d_ios(bool);
extern int kebab_volume_factory_activate(const uint8_t[16]);
extern bool kebab_volume_class_available(const uint8_t[16], uint32_t);

static int
in2020_factory_classes(mount_t volume, dev_t device, vfs_context_t context)
{
    uint8_t uuid[16];
    if (!in2020_ramdata_factory_identity(device, uuid)) {
        printf("SMPROT132 CLASSES errno=%d ram_uuid=0\n", EAUTH);
        return EAUTH;
    }
    struct vfs_attr attr;
    VFSATTR_INIT(&attr);
    VFSATTR_WANTED(&attr, f_uuid);
    const int attr_error = vfs_getattr(volume, &attr, context);
    const bool has_uuid = !attr_error && VFSATTR_IS_SUPPORTED(&attr, f_uuid);
    if ((attr_error && attr_error != ENOTSUP) ||
        (has_uuid && memcmp(attr.f_uuid, uuid, sizeof(uuid)))) {
        printf("SMPROT132 CLASSES errno=%d ram_uuid=1 vfs_errno=%d vfs_uuid=%d\n",
            EAUTH, attr_error, has_uuid);
        return EAUTH;
    }
    const int status = kebab_volume_factory_activate(uuid);
    const bool class_c = !status && kebab_volume_class_available(uuid, 3);
    const bool class_d = !status && kebab_volume_class_available(uuid, 4);
    const int error = class_c && class_d ? 0 : EAUTH;
    printf("SMPROT132 CLASSES errno=%d aks=0x%x c=%d d=%d ram_uuid=1 vfs_uuid=%d\n",
        error, (unsigned)status, class_c, class_d, has_uuid);
    return error;
}
