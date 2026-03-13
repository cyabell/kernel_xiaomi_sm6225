#include <linux/compiler_types.h>
#include <linux/preempt.h>
#include <linux/printk.h>
#include <linux/mm.h>
#include <linux/uaccess.h>
#include <asm/current.h>
#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/sched/task_stack.h>
#include <linux/ptrace.h>

#include "compat.h"

#include "allowlist.h"
#include "feature.h"
#include "manager.h"
#include "klog.h" // IWYU pragma: keep
#include "ksud.h"
#include "sucompat.h"
#include "app_profile.h"
#include "util.h"

extern void write_sulog(uint8_t sym);

#define SU_PATH "/system/bin/su"
#define SH_PATH "/system/bin/sh"

bool ksu_su_compat_enabled __read_mostly = true;

static int su_compat_feature_get(u64 *value)
{
	*value = ksu_su_compat_enabled ? 1 : 0;
	return 0;
}

static int su_compat_feature_set(u64 value)
{
	bool enable = value != 0;
	ksu_su_compat_enabled = enable;
	pr_info("su_compat: set to %d\n", enable);
	return 0;
}

static const struct ksu_feature_handler su_compat_handler = {
	.feature_id = KSU_FEATURE_SU_COMPAT,
	.name = "su_compat",
	.get_handler = su_compat_feature_get,
	.set_handler = su_compat_feature_set,
};

static void __user *userspace_stack_buffer(const void *d, size_t len)
{
	// To avoid having to mmap a page in userspace, just write below the stack
	// pointer.
	char __user *p = (void __user *)current_user_stack_pointer() - len;

	return copy_to_user(p, d, len) ? NULL : p;
}

static char __user *sh_user_path(void)
{
	static const char sh_path[] = "/system/bin/sh";

	return userspace_stack_buffer(sh_path, sizeof(sh_path));
}

static char __user *ksud_user_path(void)
{
	static const char ksud_path[] = KSUD_PATH;

	return userspace_stack_buffer(ksud_path, sizeof(ksud_path));
}

int ksu_handle_faccessat(int *dfd, const char __user **filename_user,
		int *mode, int *__unused_flags)
{
	const char su[] = SU_PATH;

	if (!ksu_is_allow_uid_for_current(current_uid().val)) {
		return 0;
	}

	char path[sizeof(su) + 1];
	memset(path, 0, sizeof(path));
	strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su, sizeof(su)))) {
        write_sulog('a');
        pr_info("faccessat su->sh!\n");
        *filename_user = sh_user_path();
    }

	return 0;
}

int ksu_handle_stat(int *dfd, const char __user **filename_user, int *flags)
{
	// const char sh[] = SH_PATH;
	const char su[] = SU_PATH;

	if (!ksu_is_allow_uid_for_current(current_uid().val)) {
		return 0;
	}

	if (unlikely(!filename_user)) {
		return 0;
	}

	char path[sizeof(su) + 1];
	memset(path, 0, sizeof(path));
	strncpy_from_user_nofault(path, *filename_user, sizeof(path));

    if (unlikely(!memcmp(path, su, sizeof(su)))) {
        write_sulog('s');
        pr_info("newfstatat su->sh!\n");
        *filename_user = sh_user_path();
    }

	return 0;
}

int ksu_handle_execve_sucompat(const char __user **filename_user,
				void *__never_use_argv, void *__never_use_envp,
				int *__never_use_flags)
{
	const char su[] = SU_PATH;
	const char __user *fn;
	char path[512];
	long ret;
	unsigned long addr;

	if (unlikely(!filename_user))
		return 0;

	addr = untagged_addr((unsigned long)*filename_user);
	fn = (const char __user *)addr;
	memset(path, 0, sizeof(path));
	ret = strncpy_from_user_nofault(path, fn, sizeof(path));

	if (ret < 0 && try_set_access_flag(addr)) {
		ret = strncpy_from_user_nofault(path, fn, sizeof(path));
	}

	if (ret < 0 && preempt_count()) {
		/* This is crazy, but we know what we are doing:
			* Temporarily exit atomic context to handle page faults, then restore it */
		pr_info("Access filename failed, try rescue..\n");
		preempt_enable_no_resched_notrace();
		ret = strncpy_from_user(path, fn, sizeof(path));
		preempt_disable_notrace();
	}

	if (ret < 0) {
		pr_warn("Access filename when execve failed: %ld", ret);
		return 0;
	}

	/*
	 * KernelSU Next v3.x Manager spawns libksud.so directly from the APK
	 * lib directory (e.g. /data/app/.../lib/arm64/libksud.so) to perform
	 * the initial install into /data/adb/ksud.  On kernel 4.19 this process
	 * inherits the untrusted_app seccomp filter and crashes on syscall 142
	 * (sched_setattr) before it can complete the install.
	 *
	 * Detect this case: the Manager process is exec-ing a path that ends
	 * with "/libksud.so".  Disable seccomp so the install can proceed.
	 * This is safe because we only act when the caller is the crowned
	 * KernelSU Manager (is_manager() check).
	 */
	if (is_manager()) {
		size_t len = strnlen(path, sizeof(path));
		static const char libksud_suffix[] = "/libksud.so";
		const size_t suffix_len = sizeof(libksud_suffix) - 1;
		if (len >= suffix_len &&
		    memcmp(path + len - suffix_len, libksud_suffix, suffix_len) == 0) {
			pr_info("sucompat: manager exec libksud.so detected, disabling seccomp\n");
			escape_with_root_profile();
			return 0;
		}
	}

	/* Standard su-compat path: only process allowed UIDs */
	if (!ksu_is_allow_uid_for_current(current_uid().val))
		return 0;

	/* path buffer is 512 bytes but su is only 16; compare only su length */
	if (likely(memcmp(path, su, sizeof(su) - 1) || path[sizeof(su) - 1] != '\0'))
		return 0;

	write_sulog('x');

	pr_info("sys_execve su found\n");
	*filename_user = ksud_user_path();

	escape_with_root_profile();

	return 0;
}

// sucompat: permitted process can execute 'su' to gain root access.
void ksu_sucompat_init()
{
	if (ksu_register_feature_handler(&su_compat_handler)) {
		pr_err("Failed to register su_compat feature handler\n");
	}
}

void ksu_sucompat_exit()
{
	ksu_unregister_feature_handler(KSU_FEATURE_SU_COMPAT);
}
