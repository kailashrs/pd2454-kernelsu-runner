#ifndef KSU_BOOT_H
#define KSU_BOOT_H

#include <stddef.h>
#include "profile.h"

/*
 * Boot KernelSU from an already-root, permissive process.
 *
 * The caller must pass the loaded runtime profile, must have uid 0 and the
 * full capability set, and must have cleared selinux_state->enforcing (the
 * exploit's escalation provides both).  Returns 0 when the module is live
 * and the ksud userspace was installed; Enforcing is restored on every
 * path.
 */
struct ksu_features {
    int su_compat;       /* default 1 (verified 99491/98260 flow) */
    int shell_adb_only;  /* default 0 */
};

int ksu_boot_inline(const struct cve99491_profile *prof,
                    const struct ksu_features *feat,
                    unsigned long long slide, const char *syms_path);

/* Extract/cache ksud + kernelsu.ko under ksu_workdir without loading. */
int ksu_cache_prepare(const struct cve99491_profile *prof);

/* <ksu_workdir>/ko-syms-<uname release>.txt */
void ksu_default_syms(const struct cve99491_profile *prof, char *buf,
                      size_t size);

/* `tool pm-probe [PACKAGE]`: binder-only diagnostic using the loaded
 * profile's pm_* keys.  The package defaults to prof->ksu_manager; no
 * UAF, markers or root are required. */
int ksu_pm_probe(const struct cve99491_profile *prof, const char *package);

#endif
