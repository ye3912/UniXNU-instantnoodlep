/* SPDX-License-Identifier: MIT */
/* Included after XNU's mount allocator and its failure cleanup. */
void set_rootvnode(vnode_t);
static int
in2020_appos_device_namespace(void)
{
	mount_t devfs = NULL;
	vfs_context_t ctx = vfs_context_kernel();
	if (rootvnode != NULLVP) {
		return EBUSY;
	}
	int error = vfs_rootmountalloc("devfs", "devfs", &devfs);
	if (error) {
		return error;
	}
	error = VFS_MOUNT(devfs, NULLVP, USER_ADDR_NULL, ctx);
	if (error) {
		vfs_rootmountfailed(devfs);
		return error;
	}
	vfs_unbusy(devfs);
	mount_list_add(devfs);
	vnode_t root = NULLVP;
	error = VFS_ROOT(devfs, &root, ctx);
	if (error) {
		return error;
	}
	error = vnode_ref(root);
	if (!error) {
		set_rootvnode(root);
	}
	vnode_put(root);
	return error;
}

int
in2020_mount_appos_readonly(dev_t selected, const char *bsd_name, mount_t *result)
{
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t device = NULLVP;
	mount_t mp = NULL;
	int error = in2020_appos_device_namespace();
	if (error) {
		return error;
	}
	error = bdevvp(selected, &device);
	if (error) {
		return error;
	}
	error = vfs_mountedon(device);
#if CONFIG_MACF
	if (!error) {
		error = mac_vnode_check_open(ctx, device, FREAD);
	}
#endif
	if (!error) {
		error = VNOP_OPEN(device, FREAD, ctx);
	}
	if (error) {
		vnode_rele(device);
		vnode_put(device);
		return error;
	}
	error = vfs_rootmountalloc("apfs", bsd_name, &mp);
	if (!error) {
		/* A detached diagnostic volume cannot become the system root. */
		mp->mnt_flag &= ~MNT_ROOTFS;
		mp->mnt_flag |= MNT_RDONLY | MNT_NOEXEC | MNT_NODEV | MNT_NOSUID | MNT_DONTBROWSE;
		mp->mnt_kern_flag |= MNTK_KERNEL_MOUNT;
		strlcpy(mp->mnt_vfsstat.f_mntonname, "/.appos-probe", MAXPATHLEN);
		snprintf(mp->mnt_vfsstat.f_mntfromname, MAXPATHLEN, "/%s", bsd_name);
		mp->mnt_devvp = device;
		/*
		 * The 20H392 APFS callback copies the 0x144 bytes following
		 * the device-path pointer consumed by mount_common(). We
		 * have already opened the verified device vnode. Use the same
		 * normal-volume request as the stock mount path, with the
		 * default owner and group of -1. NULL selects boot mounting.
		 */
		uint8_t payload[0x144] = {0};
		const uint16_t normal_mount = 1;
		const uint32_t default_owner = UINT32_MAX;
		memcpy(payload + 0x08, &normal_mount, sizeof(normal_mount));
		memcpy(payload + 0x13c, &default_owner, sizeof(default_owner));
		memcpy(payload + 0x140, &default_owner, sizeof(default_owner));
		error = VFS_MOUNT(mp, device, CAST_USER_ADDR_T(payload), ctx);
	}
	if (error) {
		if (mp) {
			vfs_rootmountfailed(mp);
		}
		(void)VNOP_CLOSE(device, FREAD, ctx);
		vnode_rele(device);
		vnode_put(device);
		return error;
	}
	mp->mnt_devvp->v_specflags |= SI_MOUNTEDON;
	(void)vfs_init_io_attributes(mp->mnt_devvp, mp);
	vfs_unbusy(mp);
	mount_list_add(mp);
	vnode_put(device);
	*result = mp;
	return 0;
}
