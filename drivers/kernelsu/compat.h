/* SPDX-License-Identifier: GPL-2.0
 *
 * KernelSU Next - Linux 4.19 compatibility shims
 *
 * Backports APIs that were added in later kernel versions.
 */
#ifndef __KSU_COMPAT_H
#define __KSU_COMPAT_H

#include <linux/version.h>

/* ---------- pgtable.h compat (added in 5.8) ---------- */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#include <linux/mm.h>
#include <asm/pgtable.h>
#endif

/* ---------- mmap_lock compat (added in 5.8) ---------- */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#include <linux/rwsem.h>
static inline int ksu_mmap_read_trylock(struct mm_struct *mm)
{
	return down_read_trylock(&mm->mmap_sem);
}
static inline void ksu_mmap_read_unlock(struct mm_struct *mm)
{
	up_read(&mm->mmap_sem);
}
#define mmap_read_trylock(mm) ksu_mmap_read_trylock(mm)
#define mmap_read_unlock(mm)  ksu_mmap_read_unlock(mm)
#endif

/* ---------- strncpy_from_user_nofault compat (added in 5.8) ---------- */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#include <linux/uaccess.h>
static inline long strncpy_from_user_nofault(char *dst,
					     const void __user *unsafe_addr,
					     long count)
{
	return strncpy_from_unsafe_user(dst, unsafe_addr, count);
}
#endif

/* ---------- copy_from/to_user_nofault compat (added in 5.8) ---------- */
/* In 4.19, use probe_user_read / probe_user_write instead */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 8, 0)
#include <linux/uaccess.h>
static inline long copy_from_user_nofault(void *dst,
		const void __user *src, size_t size)
{
	return probe_user_read(dst, src, size);
}
static inline long copy_to_user_nofault(void __user *dst,
		const void *src, size_t size)
{
	return probe_user_write(dst, src, size);
}
#endif

/* ---------- MODULE_IMPORT_NS compat (added in 5.4) ---------- */
#ifndef MODULE_IMPORT_NS
#define MODULE_IMPORT_NS(ns)
#endif

/* ---------- task_work_add notify_mode compat (added in 5.10) ---------- */
/* In 4.19 the third arg is a plain bool; TWA_RESUME == true */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 10, 0)
#ifndef TWA_RESUME
#define TWA_RESUME true
#endif
#ifndef TWA_NOTIFY
#define TWA_NOTIFY false
#endif
#endif

/* ---------- path_mount compat (added in 5.9) ---------- */
/* In 4.19, path_mount() does not exist; use do_mount() via the path string */
#if LINUX_VERSION_CODE < KERNEL_VERSION(5, 9, 0)
#include <linux/namei.h>
#include <linux/path.h>
#include <linux/fs.h>
static inline int ksu_path_mount(const char *dev_name, struct path *path,
				 const char *type, unsigned long flags,
				 void *data)
{
	char buf[256];
	char *p = d_path(path, buf, sizeof(buf));
	if (IS_ERR(p))
		return PTR_ERR(p);
	return do_mount(dev_name, p, type, flags, data);
}
#define path_mount(dev, path, type, flags, data) \
	ksu_path_mount(dev, path, type, flags, data)
#endif

#endif /* __KSU_COMPAT_H */
