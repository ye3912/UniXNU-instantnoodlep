/* SPDX-License-Identifier: MIT */
#include <libkern/OSKextLib.h>
#include <libkern/libkern.h>
#include <pexpert/pexpert.h>
#include <sys/mount_internal.h>

volatile uint32_t in2020_apfs_probe_state;
volatile uint32_t in2020_apfs_probe_before;
volatile uint32_t in2020_apfs_probe_after;
volatile uint32_t in2020_apfs_probe_load_status;
volatile uintptr_t in2020_apfs_probe_mount;
uint32_t in2020_apfs_load_complete;
void in2020_apfs_match_resources(void);
void in2020_apfs_observe_vfs(void);
OSReturn in2020_apfs_load_personality(void);

static uint32_t
in2020_apfs_vfs_entries(uintptr_t *mount_address)
{
	uint32_t count = 0;
	*mount_address = 0;
	mount_list_lock();
	for (const struct vfstable *fs = vfsconf; fs != NULL; fs = fs->vfc_next) {
		if (strncmp(fs->vfc_name, "apfs", sizeof(fs->vfc_name)) == 0) {
			++count;
			if (fs->vfc_vfsops != NULL) {
				*mount_address = (uintptr_t)fs->vfc_vfsops->vfs_mount;
			}
		}
	}
	mount_list_unlock();
	return count;
}

static void
in2020_run_apfs_probe(void)
{
	uint32_t enabled = 0;
	if (!PE_parse_boot_argn("in2020-apfs-probe", &enabled, sizeof(enabled)) || enabled != 1) {
		return;
	}

	uintptr_t mount_address = 0;
	in2020_apfs_probe_state = 1;
	in2020_apfs_probe_before = in2020_apfs_vfs_entries(&mount_address);
	if (in2020_apfs_probe_before != 0) {
		printf("SMAPFS106 unexpected preexisting VFS entries=%u\n", in2020_apfs_probe_before);
		return;
	}
	printf("SMAPFS106 loading original APFS at BSD pre-root\n");
	in2020_apfs_probe_load_status = in2020_apfs_load_personality();
	if (in2020_apfs_probe_load_status != kOSReturnSuccess) {
		printf("SMAPFS106 load failed 0x%x\n", in2020_apfs_probe_load_status);
		return;
	}
	__atomic_store_n(&in2020_apfs_load_complete, 1, __ATOMIC_RELEASE);
	in2020_apfs_match_resources();
}

void
in2020_apfs_observe_vfs(void)
{
	if (in2020_apfs_probe_state == 2) {
		return;
	}
	uintptr_t mount_address;
	in2020_apfs_probe_after = in2020_apfs_vfs_entries(&mount_address);
	in2020_apfs_probe_mount = mount_address;
	const bool pass = in2020_apfs_probe_load_status == kOSReturnSuccess &&
	    in2020_apfs_probe_after == 1 && mount_address != 0;
	in2020_apfs_probe_state = pass ? 2 : 1;
	printf("SMAPFS106 %s load=0x%x vfs_before=%u vfs_after=%u mount=%llx\n",
	    pass ? "VFS REGISTERED" : "VFS PENDING", in2020_apfs_probe_load_status,
	    in2020_apfs_probe_before, in2020_apfs_probe_after, (unsigned long long)mount_address);
}
