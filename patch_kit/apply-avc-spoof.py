#!/usr/bin/env python3
"""Port the main-branch `avc_spoof` feature into the SukiSU `builtin` (kernel-only) tree.

The builtin branch is a unity build: kernel/ksu_main.c #include's every other .c
file, so adding a feature means dropping the sources in and wiring four places.

Idempotent: running twice is a no-op.
"""
import pathlib
import re
import shutil
import sys

KIT = pathlib.Path(__file__).resolve().parent


def read(p: pathlib.Path) -> str:
    return p.read_text(encoding="utf-8", errors="surrogateescape")


def write(p: pathlib.Path, s: str) -> None:
    p.write_text(s, encoding="utf-8", errors="surrogateescape")


def must(cond, msg):
    if not cond:
        print(f"[avc-spoof] FAIL: {msg}")
        sys.exit(1)


def insert_after(text, anchor, payload, what):
    if payload.strip() in text:
        print(f"[avc-spoof] already present: {what}")
        return text
    idx = text.find(anchor)
    must(idx >= 0, f"anchor not found for {what}")
    idx += len(anchor)
    print(f"[avc-spoof] patched: {what}")
    return text[:idx] + payload + text[idx:]


def _already_builtin(root: pathlib.Path) -> bool:
    """builtin-new 起 avc_spoof 与 selinux_mask 已在上游内核代码里，无需移植。

    root 可能是仓库根、也可能是 <repo>/kernel，两种都要认。
    """
    for kdir in (root, root / "kernel"):
        if not (kdir / "feature/avc_spoof.c").is_file():
            continue
        for u in (kdir / "include/uapi/feature.h", kdir / "uapi/feature.h"):
            try:
                if "KSU_FEATURE_AVC_SPOOF" in read(u):
                    return True
            except OSError:
                pass
    return False


def main() -> None:
    root = pathlib.Path(sys.argv[1]).resolve()
    kdir = root if (root / "ksu_main.c").is_file() else root / "kernel"
    if _already_builtin(root):
        print("[avc-spoof] skip: avc_spoof already in upstream tree")
        return
    must(kdir.is_dir(), f"{kdir} is not a directory")
    must((kdir / "ksu_main.c").is_file(), "ksu_main.c not found (extra module layout?)")

    # 1) drop the sources
    (kdir / "feature").mkdir(exist_ok=True)
    for name in ("avc_spoof.c", "avc_spoof.h", "selinux_mask.c", "selinux_mask.h"):
        shutil.copyfile(KIT / "feature" / name, kdir / "feature" / name)
    print("[avc-spoof] copied feature/avc_spoof.c, feature/avc_spoof.h")

    # 2) uapi enum
    f = kdir / "include/uapi/feature.h"
    t = read(f)
    if "KSU_FEATURE_AVC_SPOOF" not in t:
        anchor = "    KSU_FEATURE_MOUNT_HIDE = 16,\n"
        t = insert_after(t, anchor, "    KSU_FEATURE_AVC_SPOOF = 10003,\n", "uapi feature id")
        write(f, t)
    else:
        print("[avc-spoof] already present: uapi feature id")

    # 3) name table
    f = kdir / "policy/feature.c"
    t = read(f)
    if 'avc_spoof"' not in t:
        anchor = '    [KSU_FEATURE_MOUNT_HIDE] = "mount_hide",\n'
        t = insert_after(t, anchor, '    [KSU_FEATURE_AVC_SPOOF] = "avc_spoof",\n', "feature name table")
        write(f, t)
    else:
        print("[avc-spoof] already present: feature name table")

    # 4) unity build wiring + init call
    f = kdir / "ksu_main.c"
    t = read(f)
    if '#include "feature/avc_spoof.h"' not in t:
        anchor = '#include "feature/mount_hide.h"\n'
        if anchor not in t:
            anchor = '#include "policy/feature.h"\n'
        t = insert_after(t, anchor, '#include "feature/avc_spoof.h"\n', "header include")
    if '#include "feature/avc_spoof.c"' not in t:
        anchor = '#include "feature/mount_hide.c"\n'
        t = insert_after(t, anchor, '#include "feature/avc_spoof.c"\n', "unity build include")
    if "ksu_avc_spoof_init();" not in t:
        anchor = "    ksu_feature_init();\n"
        t = insert_after(t, anchor, "    ksu_avc_spoof_init();\n", "init call")
    write(f, t)

    # 5) boot-completed hook
    f = kdir / "runtime/ksud.c"
    t = read(f)
    if "ksu_avc_spoof_late_init();" not in t:
        anchor = "    ksu_selinux_hide_drop_backup_if_unused();\n#endif\n"
        must(anchor in t, "on_boot_completed anchor not found")
        t = insert_after(t, anchor, "    ksu_avc_spoof_late_init();\n", "boot-completed hook")
        write(f, t)
    else:
        print("[avc-spoof] already present: boot-completed hook")


    # 6) unity build: feature.c 的 forced_mask/forced_pending 与 extension.c 同名同型，
    #    平时被静默合并成同一块内存（潜在 bug），特性表扩容后类型不同直接编译失败。
    f = kdir / "policy/feature.c"
    t = read(f)
    if "feature_forced_mask" not in t:
        for old, new in (("forced_pending", "feature_forced_pending"), ("forced_mask", "feature_forced_mask")):
            t = re.sub(r"\b%s\b" % old, new, t)
        write(f, t)
        print("[avc-spoof] renamed forced_mask/forced_pending -> feature_* (avoid extension.c clash)")
    else:
        print("[avc-spoof] already present: bitmap rename")


    # 7) selinux_mask: 让普通应用解析 su/ksu 上下文时拿到和原生一致的 -EINVAL
    f = kdir / "ksu_main.c"
    t = read(f)
    if '#include "feature/selinux_mask.h"' not in t:
        anchor = '#include "feature/avc_spoof.h"\n'
        t = insert_after(t, anchor, '#include "feature/selinux_mask.h"\n', "mask header include")
    if '#include "feature/selinux_mask.c"' not in t:
        anchor = '#include "feature/avc_spoof.c"\n'
        t = insert_after(t, anchor, '#include "feature/selinux_mask.c"\n', "mask unity include")
    if "ksu_selinux_mask_init();" not in t:
        anchor = "    ksu_avc_spoof_init();\n"
        t = insert_after(t, anchor, "    ksu_selinux_mask_init();\n", "mask init call")
    write(f, t)

    print("[avc-spoof] done")


if __name__ == "__main__":
    main()
