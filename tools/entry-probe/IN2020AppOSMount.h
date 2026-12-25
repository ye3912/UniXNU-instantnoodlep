/* SPDX-License-Identifier: MIT */
#include <libkern/crypto/sha2.h>
#include "IN2020AppOSIdentity.h"

bool in2020_appos_select(dev_t *, char *, size_t);
int in2020_mount_appos_readonly(dev_t, const char *, mount_t *);
volatile uint32_t in2020_appos_mount_stage;
volatile int in2020_appos_mount_errno;
volatile uint32_t in2020_appos_mount_bytes;

static int
in2020_appos_read_sample(mount_t mp, dev_t selected)
{
	const char *sample = IN2020_APPOS_SAMPLE;
	vfs_context_t ctx = vfs_context_kernel();
	vnode_t app_root = NULLVP;
	if (vfs_flags(mp) & MNT_RDONLY &&
	    strncmp(vfs_statfs(mp)->f_fstypename, "apfs", MFSNAMELEN) == 0) {
		vnode_t device = vfs_devvp(mp);
		if (!device) {
			return ENODEV;
		}
		const dev_t mounted = vnode_specrdev(device);
		vnode_put(device);
		if (mounted != selected) {
			return ENODEV;
		}
	} else {
		return EROFS;
	}
	in2020_appos_mount_stage = 4;
	int error = VFS_ROOT(mp, &app_root, ctx);
	if (error) {
		return error;
	}
	/* Resolve only the pinned path on this detached volume. */
	vnode_t file = app_root;
	while (*sample != '\0') {
		const char *separator = strchr(sample, '/');
		const size_t length = separator ? (size_t)(separator - sample) : strlen(sample);
		struct componentname name = {
			.cn_nameiop = LOOKUP, .cn_flags = ISLASTCN,
			.cn_context = ctx, .cn_nameptr = (char *)sample, .cn_namelen = (int)length,
		};
		vnode_t child = NULLVP;
		error = vnode_isdir(file) && vnode_mount(file) == mp
		    ? vnode_authorize(file, NULLVP, KAUTH_VNODE_SEARCH, ctx) : ENOTDIR;
		if (!error) {
			error = VNOP_LOOKUP(file, &child, &name, ctx);
		}
		vnode_put(file);
		if (error) {
			return error;
		}
		file = child;
		sample += length + (separator != NULL);
	}
	if (!vnode_isreg(file) || vnode_mount(file) != mp) {
		vnode_put(file);
		return EINVAL;
	}
	in2020_appos_mount_stage = 5;
	uint8_t data[IN2020_APPOS_SAMPLE_SIZE + 1];
	int resid = sizeof(data);
	error = vn_rdwr(UIO_READ, file, (char *)data, sizeof(data), 0, UIO_SYSSPACE, 0,
	    vfs_context_ucred(ctx), &resid, vfs_context_proc(ctx));
	vnode_put(file);
	if (error || resid != 1) {
		return error ? error : EIO;
	}
	uint8_t digest[SHA256_DIGEST_LENGTH];
	SHA256_CTX hash;
	SHA256_Init(&hash);
	SHA256_Update(&hash, data, IN2020_APPOS_SAMPLE_SIZE);
	SHA256_Final(digest, &hash);
	if (memcmp(digest, in2020_expected_appos_sample_sha256, sizeof(digest)) != 0) {
		return EIO;
	}
	in2020_appos_mount_bytes = IN2020_APPOS_SAMPLE_SIZE;
	return 0;
}

static int
in2020_appos_mount_once(void)
{
	in2020_appos_mount_stage = 1;
	dev_t selected = NODEV;
	char name[DEVMAXNAMESIZE];
	if (!in2020_appos_select(&selected, name, sizeof(name))) {
		return ENODEV;
	}
	in2020_appos_mount_stage = 2;
	if (!TAILQ_EMPTY(&mountlist) || rootvnode != NULLVP) {
		return EBUSY;
	}
	printf("SMAPPOS111 selected uuid=%s bsd=%s dev=0x%x\n", IN2020_APPOS_UUID, name, selected);
	mount_t mp = NULL;
	const int error = in2020_mount_appos_readonly(selected, name, &mp);
	if (error) {
		return error;
	}
	in2020_appos_mount_stage = 3;
	return in2020_appos_read_sample(mp, selected);
}

__attribute__((noinline))
void
in2020_appos_mount_finished(void)
{
	printf("SMAPPOS111 %s stage=%u errno=%d bytes=%u\n",
	    in2020_appos_mount_stage == 6 ? "READONLY FILE VERIFIED" : "STOP",
	    in2020_appos_mount_stage, in2020_appos_mount_errno, in2020_appos_mount_bytes);
}

static void
in2020_run_appos_probe(void)
{
	uint32_t enabled = 0;
	if (!PE_parse_boot_argn("in2020-appos-probe", &enabled, sizeof(enabled)) || enabled != 1) {
		return;
	}
	in2020_appos_mount_errno = in2020_appos_mount_once();
	if (!in2020_appos_mount_errno) {
		in2020_appos_mount_stage = 6;
	}
	in2020_appos_mount_finished();
}
