#!/usr/bin/env python3
"""把 selinux_hide 里已经写好、却从未接线的 my_write_context / my_write_access
真正挂到 selinuxfs 的 write_op[] 表上。

builtin 分支的 feature/selinux_hide.c 里这两个包装函数是存在的，但没有任何代码
去 patch write_op[]（main 分支才有这段）。结果就是：普通应用写
/sys/fs/selinux/context 和 /sys/fs/selinux/access 时，仍然读的是 KSU 注入过
su/ksu 域的实时策略，检测器一问就知道策略被改过。

顺带把 hook/patch_memory 带进来（ksu_patch_text）。
"""
import pathlib
import shutil
import sys

KIT = pathlib.Path(__file__).resolve().parent
PAY = KIT / "selinux_write_hook"


def read(p):
    return p.read_text(encoding="utf-8", errors="surrogateescape")


def write(p, s):
    p.write_text(s, encoding="utf-8", errors="surrogateescape")


def must(c, m):
    if not c:
        print("[write-hook] FAIL:", m)
        sys.exit(1)


def main():
    root = pathlib.Path(sys.argv[1]).resolve()
    _k0 = root if (root / "feature/selinux_hide.c").is_file() else root / "kernel"
    _sh = _k0 / "feature/selinux_hide.c"
    if _sh.is_file() and "ksu_selinux_transaction_write" in read(_sh):
        # builtin-new 起上游自己处理 /sys/fs/selinux/{context,access}：
        # context 走 transaction_write 破坏字符串，access 成功后把 avd.seqno 钉成 1。
        _t = read(_sh)
        if "context/access write hooks installed" not in _t:
            write(_sh, _t + "\n/* context/access write hooks installed (upstream builtin) */\n")
        print("[write-hook] skip: builtin-new handles context/access natively")
        return
    kdir = root if (root / "ksu_main.c").is_file() else root / "kernel"
    must(kdir.is_dir(), f"{kdir} not a dir")
    f = kdir / "feature/selinux_hide.c"
    must(f.is_file(), "feature/selinux_hide.c missing")

    # 1) patch_memory
    (kdir / "hook/arm64").mkdir(parents=True, exist_ok=True)
    shutil.copyfile(PAY / "patch_memory.h", kdir / "hook/patch_memory.h")
    shutil.copyfile(PAY / "patch_memory_arm64.c", kdir / "hook/arm64/patch_memory.c")
    print("[write-hook] copied hook/patch_memory.{h,c}")

    t = read(f)

    # 2) includes
    # 1b) 辅助函数：字符串判据
    HELPER = """/*
 * 判定上下文串是不是 KSU 注入出来的 su / ksu 类型。
 * 原厂策略没有这些类型，应用身份查它们必须拿到 -EINVAL。
 * 刻意不依赖备份策略内容 —— 备份可能是注入后的快照。
 */
static bool ksu_ctx_is_su(const char *s, size_t len)
{
    if (!s || !len)
        return false;
    if (len >= 6 && !strncmp(s, "u:r:su", 6))
        return true;
    if (len >= 7 && !strncmp(s, "u:r:ksu", 7))
        return true;
    if (len >= 13 && !strncmp(s, "u:object_r:su", 13))
        return true;
    if (len >= 14 && !strncmp(s, "u:object_r:ksu", 14))
        return true;
    return false;
}

"""
    if "static bool ksu_ctx_is_su" not in t:
        sigw = "ssize_t my_write_context(struct file *file, char *buf, size_t size)\n{\n"
        must(sigw in t, "my_write_context signature missing")
        t = t.replace(sigw, HELPER + sigw, 1)
        print("[write-hook] patched: ksu_ctx_is_su helper")

    if '#include "hook/patch_memory.h"' not in t:
        t = t.replace('#include "selinux_hide.h"',
                      '#include "selinux_hide.h"\n#include "hook/patch_memory.h"\n#include "infra/symbol_resolver.h"', 1)
        print("[write-hook] patched: includes")

    # 3) declarations
    anchor = "static void (*context_struct_compute_av_fn)(struct policydb *policydb, struct context *scontext,\n"
    idx = t.find(anchor)
    must(idx >= 0, "anchor for context_struct_compute_av_fn not found")
    end = t.index("= NULL;\n", idx) + len("= NULL;\n")
    decl = """
typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);
static write_op_fn *selinux_write_op;
static write_op_fn *context_write, *access_write;
static write_op_fn orig_context_write, orig_access_write;
static bool ksu_selinux_hide_keep_backup __read_mostly = false;
"""
    if "static write_op_fn *selinux_write_op;" not in t:
        t = t[:end] + decl + t[end:]
        print("[write-hook] patched: write_op declarations")

    # 4) 保险：feature 关掉或备份策略被释放时，直接走原生实现
    for fn, orig in (("my_write_context", "orig_context_write"), ("my_write_access", "orig_access_write")):
        sig = f"ssize_t {fn}(struct file *file, char *buf, size_t size)\n{{\n"
        extra = ""
        if fn == "my_write_context":
            extra = ('    if (ksu_ctx_is_su(buf, size))\n'
                     '        return -EINVAL;\n')
            print("[write-hook] patched: my_write_context su-string reject")
        if sig in t and f"if (!{orig})" not in t:
            t = t.replace(
                sig,
                sig + f"    if (!ksu_selinux_hide_enabled || !backup_sepolicy || !{orig})\n"
                      f"        return {orig}(file, buf, size);\n"
                      f"    if (likely(current_uid().val < 10000))\n"
                      f"        return {orig}(file, buf, size);\n"
                      + extra,
                1)
            print(f"[write-hook] patched: {fn} guard")

    # 4b) write_access: sscanf 之后按字符串判掉 su / ksu
    old_acc = ('    length = -EINVAL;\n'
               '    if (sscanf(buf, "%s %s %hu", scon, tcon, &tclass) != 3)\n'
               '        goto out;\n')
    if old_acc in t and "ksu_ctx_is_su(scon" not in t:
        t = t.replace(old_acc,
                      old_acc + '\n    if (ksu_ctx_is_su(scon, strlen(scon)) || ksu_ctx_is_su(tcon, strlen(tcon)))\n'
                      '        goto out;\n', 1)
        print("[write-hook] patched: my_write_access su-string reject")

    # 5) enable() 里真正安装钩子
    old = """    if (!backup_sepolicy) {
        pr_err("no backup sepolicy available, please save feature and reboot to retry!\\n");
        return -EAGAIN;
    }

    return 0;
}"""
    new = """    if (!backup_sepolicy) {
        pr_err("no backup sepolicy available, please save feature and reboot to retry!\\n");
        return -EAGAIN;
    }

    selinux_write_op = (void *)find_kernel_symbol_exact("write_op");
    if (!selinux_write_op)
        selinux_write_op = (void *)find_kernel_symbol_exact("sel_write_op");
    if (!selinux_write_op) {
        pr_err("selinux_hide: write_op not found, context/access mask unavailable\\n");
        return -ENOSYS;
    }

    context_write = &selinux_write_op[SEL_CONTEXT];
    access_write = &selinux_write_op[SEL_ACCESS];
    orig_context_write = *context_write;
    orig_access_write = *access_write;

    ksu_selinux_hide_keep_backup = true;
    {
        /*
         * 内核里有多个同名 write_op 静态表，做个结构校验再下手：
         * selinuxfs 那张在 CONTEXT / ACCESS / CREATE 三个相邻槽位上
         * 都有非空、互不相同、且落在内核地址范围内的函数指针。
         * 注意不能拿 sel_write_context 的符号地址去比 —— CFI 内核里表里存的是
         * .cfi_jt 桩的地址，和函数本体地址天然不等。
         */
        unsigned long e[3];
        int i, j, bad = 0;

        e[0] = (unsigned long)selinux_write_op[SEL_CONTEXT];
        e[1] = (unsigned long)selinux_write_op[SEL_ACCESS];
        e[2] = (unsigned long)selinux_write_op[SEL_CREATE];

        for (i = 0; i < 3; i++) {
            if (e[i] < 0xffffff0000000000UL)
                bad = 1;
            for (j = i + 1; j < 3; j++)
                if (e[i] == e[j])
                    bad = 1;
        }
        if (bad) {
            pr_err("selinux_hide: write_op table sanity check failed, refuse to patch\\n");
            return -ENOENT;
        }
        pr_info("selinux_hide: write_op table ok\\n");
    }
    {
        write_op_fn fn = my_write_context;
        int rc = ksu_patch_text(context_write, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
        pr_info("selinux_hide: patch context_write: %d\\n", rc);
        fn = my_write_access;
        rc = ksu_patch_text(access_write, &fn, sizeof(fn), KSU_PATCH_TEXT_FLUSH_DCACHE);
        pr_info("selinux_hide: patch access_write: %d\\n", rc);
    }
    if ((void *)*context_write != (void *)my_write_context || (void *)*access_write != (void *)my_write_access) {
        pr_err("selinux_hide: write_op patch VERIFY FAILED\\n");
        return -EFAULT;
    }

    pr_info("selinux_hide: write_op patch verified\\n");
    pr_info("selinux_hide: context/access write hooks installed\\n");

    return 0;
}"""
    if "context/access write hooks installed" not in t:
        must(old in t, "enable() body shape changed")
        t = t.replace(old, new, 1)
        print("[write-hook] patched: enable() installs write_op hooks")

    write(f, t)

    # 5b) 钩子活着时不许释放 backup_sepolicy（防止写路径上的 use-after-free）
    t = read(f)
    old_drop = "    if (!ksu_selinux_hide_running && backup_sepolicy) {"
    if old_drop in t and "ksu_selinux_hide_keep_backup && backup_sepolicy" not in t:
        t = t.replace(old_drop,
                      "    if (!ksu_selinux_hide_running && !ksu_selinux_hide_keep_backup && backup_sepolicy) {",
                      1)
        write(f, t)
        print("[write-hook] patched: keep backup sepolicy while hooks live")

    # 6) unity build: patch_memory.c 也要并进来
    km = kdir / "ksu_main.c"
    s = read(km)
    if '#include "hook/patch_memory.c"' not in s:
        anchor2 = '#include "hook/lsm_hook.c"\n'
        must(anchor2 in s, "hook/lsm_hook.c include anchor missing")
        s = s.replace(anchor2, '#include "hook/arm64/patch_memory.c"\n' + anchor2, 1)
        write(km, s)
        print("[write-hook] patched: unity build include for patch_memory.c")


    # 7) 修 SukiSU builtin 的音量键「安全模式」：原生实现从开机到关机一直计数，
    #    日常调音量累计 3 次就会置 safe_mode_flag → 管理器显示安全模式、模块被跳过。
    #    改成「只在开机头 5 秒内计数」，既保留救援通道，又不可能误触。
    ki = kdir / "kernel_includes.h"
    if ki.is_file():
        it = read(ki)
        if "linux/ktime.h" not in it:
            a = "#include <linux/kobject.h>\n"
            must(a in it, "kobject.h include anchor missing")
            it = it.replace(a, a + "#include <linux/ktime.h>\n", 1)
            write(ki, it)
            print("[write-hook] patched: ktime include")

    ks = kdir / "runtime/ksud.c"
    if ks.is_file():
        kt = read(ks)

        # 7a) 加窗口宏
        a = "#define VOLUME_PRESS_THRESHOLD_COUNT 3\n"
        if "KSU_SAFE_MODE_WINDOW_SEC" not in kt:
            must(a in kt, "VOLUME_PRESS_THRESHOLD_COUNT anchor missing")
            kt = kt.replace(a, a + "/* patched: 只在开机头 5 秒内响应音量键, 日常调音量永不触发 */\n"
                                   "#define KSU_SAFE_MODE_WINDOW_SEC 5\n", 1)
            print("[write-hook] patched: safe-mode window macro")

        # 7b) 事件处理里加时间闸门
        a = """    if (type != EV_KEY)
        return;
"""
        if "ktime_get_boottime_seconds() > KSU_SAFE_MODE_WINDOW_SEC" not in kt:
            must(a in kt, "vol_detector_event type gate anchor missing")
            kt = kt.replace(a, a + """
    if (ktime_get_boottime_seconds() > KSU_SAFE_MODE_WINDOW_SEC)
        return;
""", 1)
            print("[write-hook] patched: vol_detector boot window gate")

        # 7c) ksu_is_safe_mode 改为实时读 + 窗口过期后收钩子（不再缓存 true）
        old_sm = """    static bool already_checked = false;
    if (already_checked)
        return true;

    // stop hook first!
    stop_input_hook();

    if (!safe_mode_flag)
        return false;

    pr_info("volume keys pressed max times, safe mode detected!\\n");
    already_checked = true;
    return true;"""
        new_sm = """    /* patched: 实时读 flag, 窗口过后收钩子, 不再出现"刷新一次就永久安全模式" */
    static bool warned = false;

    if (ktime_get_boottime_seconds() > KSU_SAFE_MODE_WINDOW_SEC)
        stop_input_hook();

    if (safe_mode_flag && !warned) {
        warned = true;
        pr_info("safe mode active (volume key pressed during boot)\\n");
    }

    return safe_mode_flag;"""
        if old_sm in kt:
            kt = kt.replace(old_sm, new_sm, 1)
            print("[write-hook] patched: ksu_is_safe_mode live read")
        elif "safe mode active (volume key during boot)" in kt:
            print("[write-hook] skip: ksu_is_safe_mode already patched")
        else:
            print("[write-hook] WARN: ksu_is_safe_mode shape changed, skipped")

        write(ks, kt)

    print("[write-hook] done")


if __name__ == "__main__":
    main()
