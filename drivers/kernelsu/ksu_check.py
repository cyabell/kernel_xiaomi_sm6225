#!/usr/bin/env python3
import os, re, sys

KSU  = '/mnt/HC_Volume_104511715/ROMs/pixelos/kernel/xiaomi/sm6225/drivers/kernelsu'
KERN = '/mnt/HC_Volume_104511715/ROMs/pixelos/kernel/xiaomi/sm6225'
SELINUX = os.path.join(KERN, 'security/selinux')
SS      = os.path.join(SELINUX, 'ss')

PASS = 'PASS'
FAIL = 'FAIL'
WARN = 'WARN'

results = []

def ok(section, msg):   results.append((PASS, section, msg))
def fail(section, msg): results.append((FAIL, section, msg))
def warn(section, msg): results.append((WARN, section, msg))

def kern_has(relpath):
    return os.path.exists(os.path.join(KERN, relpath))

def file_has(filepath, pattern):
    try:
        return bool(re.search(pattern, open(filepath).read()))
    except:
        return False

def all_ksu_c(subdir=None):
    base = os.path.join(KSU, subdir) if subdir else KSU
    for root, dirs, files in os.walk(base):
        for f in files:
            if f.endswith('.c') or f.endswith('.h'):
                yield os.path.join(root, f), f

def defconfig_val(key):
    df = os.path.join(KERN, 'arch/arm64/configs/vendor/spes-perf_defconfig')
    for l in open(df):
        l = l.strip()
        if l == 'CONFIG_' + key + '=y':    return 'y'
        if l == 'CONFIG_' + key + '=m':    return 'm'
        if l == '# CONFIG_' + key + ' is not set': return 'n'
    return None

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 1 — linux/ header resolution
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "01.Headers/linux"
missing_hdrs = set()
for path, fname in all_ksu_c():
    content = open(path).read()
    for m in re.finditer(r'#include\s+[<"]linux/([^>"]+)[>"]', content):
        h = m.group(1)
        found = any(os.path.exists(os.path.join(KERN, base, 'linux', h)) for base in [
            'include', 'include/uapi', 'include/generated',
            'arch/arm64/include', 'arch/arm64/include/uapi',
        ])
        if not found and 'pgtable.h' not in h:
            missing_hdrs.add(fname + ': <linux/' + h + '>')
for h in sorted(missing_hdrs):
    fail(SECTION, h)
if not missing_hdrs:
    ok(SECTION, "All linux/ headers resolvable")

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 2 — asm/ header resolution
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "02.Headers/asm"
missing_asm = set()
for path, fname in all_ksu_c():
    content = open(path).read()
    for m in re.finditer(r'#include\s+[<"]asm/([^>"]+)[>"]', content):
        h1 = os.path.join(KERN, 'arch/arm64/include/asm', m.group(1))
        h2 = os.path.join(KERN, 'include/asm-generic', m.group(1))
        if not os.path.exists(h1) and not os.path.exists(h2):
            missing_asm.add(fname + ': <asm/' + m.group(1) + '>')
for h in sorted(missing_asm):
    fail(SECTION, h)
if not missing_asm:
    ok(SECTION, "All asm/ headers resolvable")

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 3 — no stray linux/pgtable.h
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "03.NoPgtable"
stray = []
for path, fname in all_ksu_c():
    if fname == 'compat.h':
        continue
    if '<linux/pgtable.h>' in open(path).read():
        stray.append(fname)
for f in stray:
    fail(SECTION, f + ' still includes <linux/pgtable.h>')
if not stray:
    ok(SECTION, "No stray <linux/pgtable.h> includes")

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 4 — compat.h shims present
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "04.CompatShims"
ch = open(os.path.join(KSU, 'compat.h')).read()
shims = [
    ('mmap_read_trylock',         'mmap_lock compat'),
    ('mmap_read_unlock',          'mmap_lock compat'),
    ('strncpy_from_user_nofault', 'strncpy compat'),
    ('TWA_RESUME',                'task_work_add compat'),
    ('path_mount',                'path_mount compat'),
    ('MODULE_IMPORT_NS',          'MODULE_IMPORT_NS compat'),
]
for sym, desc in shims:
    if sym in ch:
        ok(SECTION, 'compat.h: ' + sym + ' shim present (' + desc + ')')
    else:
        fail(SECTION, 'compat.h: MISSING shim for ' + sym + ' (' + desc + ')')

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 5 — files using compat APIs include compat.h
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "05.CompatIncludes"
COMPAT_TRIGGERS = ['TWA_RESUME','TWA_NOTIFY','path_mount',
                   'mmap_read_trylock','mmap_read_unlock',
                   'strncpy_from_user_nofault','MODULE_IMPORT_NS']
for path, fname in all_ksu_c():
    if fname == 'compat.h':
        continue
    content = open(path).read()
    used = [t for t in COMPAT_TRIGGERS if t in content]
    if used:
        if 'compat.h' in content:
            ok(SECTION, fname + ': uses ' + str(used) + ' + compat.h included')
        else:
            fail(SECTION, fname + ': uses ' + str(used) + ' but MISSING compat.h')

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 6 — seccomp_cache.c version guard
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "06.SeccompCache"
sc = open(os.path.join(KSU, 'seccomp_cache.c')).read()
if 'KERNEL_VERSION(5, 13, 0)' in sc:
    ok(SECTION, "seccomp_cache.c gated behind kernel >= 5.13")
else:
    fail(SECTION, "seccomp_cache.c NOT version-gated — struct layout mismatch on 4.19")
if sc.count('void ksu_seccomp_clear_cache') >= 2:
    ok(SECTION, "Stub functions present for < 5.13")
else:
    warn(SECTION, "Stub count unclear — verify no-op stubs for < 5.13")

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 7 — stack protector guard in ksu.c
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "07.StackGuard"
ksuc = open(os.path.join(KSU, 'ksu.c')).read()
if '__has_attribute' in ksuc and 'no_stack_protector' in ksuc:
    ok(SECTION, "ksu.c: __has_attribute(no_stack_protector) fallback present")
else:
    fail(SECTION, "ksu.c: no_stack_protector fallback MISSING")
if 'NEED_OWN_STACKPROTECTOR' in ksuc:
    ok(SECTION, "ksu.c: NEED_OWN_STACKPROTECTOR guard present")

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 8 — defconfig
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "08.Defconfig"
df_path = os.path.join(KERN, 'arch/arm64/configs/vendor/spes-perf_defconfig')
df_content = open(df_path).read()

must_y = ['KSU','MODULES','KPROBES','KRETPROBES','PERF_EVENTS',
          'FTRACE','FUNCTION_TRACER','DYNAMIC_FTRACE','FTRACE_SYSCALLS',
          'KALLSYMS_ALL']
must_not_n = ['FHANDLE','KALLSYMS','HAVE_KPROBES','HAVE_KRETPROBES']

for cfg in must_y:
    v = defconfig_val(cfg)
    if v == 'y':
        ok(SECTION, 'CONFIG_' + cfg + '=y')
    elif v is None:
        warn(SECTION, 'CONFIG_' + cfg + ' not in defconfig (relies on Kconfig default)')
    else:
        fail(SECTION, 'CONFIG_' + cfg + '=' + str(v) + ' (need y)')

for cfg in must_not_n:
    v = defconfig_val(cfg)
    if v == 'n':
        fail(SECTION, 'CONFIG_' + cfg + ' is explicitly disabled')
    else:
        ok(SECTION, 'CONFIG_' + cfg + ' not disabled (' + str(v or 'default') + ')')

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 9 — Kbuild: all obj files exist
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "09.Kbuild"
kbuild = open(os.path.join(KSU, 'Kbuild')).read()
listed = re.findall(r'kernelsu-objs\s*\+=\s*(.+?)\.o', kbuild)
for obj in listed:
    src = os.path.join(KSU, obj + '.c')
    if os.path.exists(src):
        ok(SECTION, obj + '.c')
    else:
        fail(SECTION, obj + '.c MISSING')

selinux_objs = re.findall(r'kernelsu-objs\s*\+=\s*selinux/(\w+)\.o', kbuild)
for e in selinux_objs:
    src = os.path.join(KSU, 'selinux', e + '.c')
    if os.path.exists(src):
        ok(SECTION, 'selinux/' + e + '.c')
    else:
        fail(SECTION, 'selinux/' + e + '.c MISSING')

# check ccflags
if '-I$(srctree)/security/selinux' in kbuild:
    ok(SECTION, 'ccflags: -I security/selinux present')
else:
    fail(SECTION, 'ccflags: -I security/selinux MISSING')

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 10 — SELinux kernel structures
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "10.SELinux_KernelStructs"

ss_h = os.path.join(SELINUX, 'include/security.h')
if os.path.exists(ss_h):
    ss_content = open(ss_h).read()
    for sym in ['struct selinux_state','enforcing','disabled','initialized']:
        if sym in ss_content:
            ok(SECTION, 'security.h: ' + sym)
        else:
            warn(SECTION, 'security.h: ' + sym + ' not found directly')
else:
    fail(SECTION, 'security/selinux/include/security.h NOT FOUND')

objsec_h = os.path.join(SELINUX, 'include/objsec.h')
if os.path.exists(objsec_h):
    objsec = open(objsec_h).read()
    for sym in ['task_security_struct','osid','sid']:
        if sym in objsec:
            ok(SECTION, 'objsec.h: ' + sym)
        else:
            warn(SECTION, 'objsec.h: ' + sym + ' not found')
else:
    fail(SECTION, 'security/selinux/include/objsec.h MISSING')

# ss headers
for h_name in ['symtab.h','policydb.h','avtab.h','ebitmap.h','hashtab.h','sidtab.h']:
    p = os.path.join(SS, h_name)
    if os.path.exists(p):
        ok(SECTION, 'ss/' + h_name)
    else:
        fail(SECTION, 'ss/' + h_name + ' MISSING')

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 11 — sepolicy.c struct field access vs kernel
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "11.SepolicyFields"
sep_c = open(os.path.join(KSU, 'selinux/sepolicy.c')).read()
pdb_h_content = open(os.path.join(SS,'policydb.h')).read() if os.path.exists(os.path.join(SS,'policydb.h')) else ''
avtab_h_content = open(os.path.join(SS,'avtab.h')).read() if os.path.exists(os.path.join(SS,'avtab.h')) else ''

# fields from sepolicy.c accessed on policydb
sep_pdb_fields = re.findall(r'db->(\w+)', sep_c)
for f in sorted(set(sep_pdb_fields)):
    if f in pdb_h_content:
        ok(SECTION, 'policydb.' + f + ' accessed + present in policydb.h')
    else:
        # not every field in header directly, check policydb.c
        pdb_c_path = os.path.join(SS,'policydb.c')
        in_c = f in open(pdb_c_path).read() if os.path.exists(pdb_c_path) else False
        if in_c:
            ok(SECTION, 'policydb.' + f + ' (found in policydb.c)')
        else:
            warn(SECTION, 'policydb.' + f + ' not found in policydb.h/.c — verify manually')

# avtab_extended_perms
if 'avtab_extended_perms' in avtab_h_content:
    ok(SECTION, 'avtab_extended_perms struct present in kernel (added 4.3)')
else:
    fail(SECTION, 'avtab_extended_perms MISSING — sepolicy add_xperm_rule will fail')

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 12 — selinux.c: access to selinux_state (4.19 has the struct)
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "12.SELinux_StateAccess"
ksu_sel = open(os.path.join(KSU, 'selinux/selinux.c')).read()

if 'selinux_state' in ksu_sel:
    ok(SECTION, "selinux.c uses selinux_state (4.19 style — direct struct access)")
if 'objsec.h' in ksu_sel:
    ok(SECTION, "selinux.c includes objsec.h")
else:
    fail(SECTION, "selinux.c does NOT include objsec.h")
if 'security_secctx_to_secid' in open(os.path.join(KERN,'include/linux/security.h')).read():
    ok(SECTION, "security_secctx_to_secid() available in linux/security.h")
else:
    fail(SECTION, "security_secctx_to_secid() NOT in linux/security.h")

# version guard in selinux.c
if 'LINUX_VERSION_CODE' in ksu_sel:
    ok(SECTION, "selinux.c has LINUX_VERSION_CODE guards")
else:
    warn(SECTION, "selinux.c has no LINUX_VERSION_CODE guards")

# ─────────────────────────────────────────────────────────────────────────────
# CHECK 13 — no APK / su binary
# ─────────────────────────────────────────────────────────────────────────────
SECTION = "13.NoSuBinary"
found_bad = []
for root, dirs, files in os.walk(KSU):
    for f in files:
        if f.endswith('.apk'):
            found_bad.append('APK: ' + os.path.join(root,f))
        if f == 'su':
            found_bad.append('su binary: ' + os.path.join(root,f))
for b in found_bad:
    fail(SECTION, b)
if not found_bad:
    ok(SECTION, "No APK or su binary in drivers/kernelsu/")

# ─────────────────────────────────────────────────────────────────────────────
# PRINT
# ─────────────────────────────────────────────────────────────────────────────
print()
print("=" * 72)
print("  KernelSU Next — Pre-Build Compatibility Report")
print("  Kernel: Linux 4.19 / arm64 / sm6225 / spes")
print("=" * 72)

sections = {}
for status, section, msg in results:
    sections.setdefault(section, []).append((status, msg))

for sec in sorted(sections.keys()):
    items = sections[sec]
    f_count = sum(1 for s,_ in items if s == FAIL)
    w_count = sum(1 for s,_ in items if s == WARN)
    tag = ' [FAIL]' if f_count else (' [WARN]' if w_count else ' [OK]')
    print()
    print('[' + sec + ']' + tag)
    for status, msg in items:
        prefix = '  ✗' if status==FAIL else ('  ?' if status==WARN else '  ✓')
        print(prefix + ' ' + msg)

total  = len(results)
fails  = sum(1 for s,_,_ in results if s == FAIL)
warns  = sum(1 for s,_,_ in results if s == WARN)
passes = sum(1 for s,_,_ in results if s == PASS)

print()
print("=" * 72)
print("SUMMARY  PASS:%d  WARN:%d  FAIL:%d  (total %d checks)" % (passes,warns,fails,total))
if fails == 0:
    print("VERDICT: READY TO BUILD")
else:
    print("VERDICT: " + str(fails) + " ISSUE(S) MUST BE FIXED BEFORE BUILD")
print("=" * 72)
