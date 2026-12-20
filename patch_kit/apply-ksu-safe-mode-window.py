#!/usr/bin/env python3
"""把 SukiSU 的音量键「安全模式」探测限制在开机头 5 秒。

原生实现（builtin / builtin-new 都一样）从开机一直计数到关机：
vol_detector 的 input handler 只在 ksu_is_safe_mode() 或 post_fs_data 时注销，
而这两个时机都可能永远不到，于是日常调音量累计 3 次就会置 safe_mode_flag，
管理器刷一次状态就永久显示「安全模式」。

这里做两件事：
1. vol_detector_event 里加时间闸门：开机超过 KSU_SAFE_MODE_WINDOW_SEC 秒直接 return；
2. ksu_is_safe_mode() 改成实时读 flag，窗口过后顺手收掉 input hook，
   不再有「检查过一次就 return true」的缓存 bug。

兼容 builtin（空格缩进、`bool ksu_is_safe_mode(void)`）和
builtin-new（Tab 缩进、`bool ksu_is_safe_mode()`）。
"""
import pathlib
import re
import sys

WINDOW_SEC = 5
MARK = "KSU_SAFE_MODE_WINDOW_SEC"


def read(p):
    return p.read_text(encoding="utf-8", errors="surrogateescape")


def write(p, s):
    p.write_text(s, encoding="utf-8", errors="surrogateescape")


def must(c, m):
    if not c:
        print("[safe-mode] FAIL:", m)
        sys.exit(1)


def patch_file(ks, kdir):
    """单个文件打补丁；已打过返回 False。"""
    t = read(ks)

    if MARK in t:
        return False

    # 1) ktime 头
    ki = kdir / "kernel_includes.h"
    if ki.is_file():
        it = read(ki)
        if "linux/ktime.h" not in it:
            m = re.search(r'#include <linux/kobject\.h>\r?\n', it)
            must(m, "kobject.h include anchor missing")
            it = it[:m.end()] + "#include <linux/ktime.h>\n" + it[m.end():]
            write(ki, it)
            print("[safe-mode] patched: ktime include")

    # 2) 窗口宏
    m = re.search(r'#define VOLUME_PRESS_THRESHOLD_COUNT 3[ \t]*\r?\n', t)
    must(m, "VOLUME_PRESS_THRESHOLD_COUNT anchor missing")
    t = (t[:m.end()]
         + "/* patched: 只在开机头 %d 秒内响应音量键, 日常调音量永不触发 */\n" % WINDOW_SEC
         + "#define KSU_SAFE_MODE_WINDOW_SEC %d\n" % WINDOW_SEC
         + t[m.end():])
    print("[safe-mode] patched: window macro")

    # 3) 事件处理里的时间闸门（缩进两种都吃）
    m = re.search(r'([ \t]*)if \(type != EV_KEY\)\r?\n[ \t]*return;\r?\n', t)
    must(m, "vol_detector_event type gate anchor missing")
    ind = m.group(1)
    gate = ("%sif (ktime_get_boottime_seconds() > KSU_SAFE_MODE_WINDOW_SEC)\n%s\treturn;\n"
            % (ind, ind))
    t = t[:m.end()] + gate + t[m.end():]
    print("[safe-mode] patched: vol_detector boot window gate")

    # 4) ksu_is_safe_mode 实时读 + 窗口过后收钩子
    pat = re.compile(
        r'(bool ksu_is_safe_mode\([^)]*\)\r?\n\{\r?\n)'
        r'(?:\t| +)// don\'t need to check again, userspace may call multiple times\r?\n'
        r'[\s\S]*?'
        r'(?:\t| +)return true;\r?\n\}', re.M)
    body = (
        "    /* patched: 实时读 flag, 窗口过后收钩子, 不再出现\"刷新一次就永久安全模式\" */\n"
        "    static bool warned = false;\n\n"
        "    if (ktime_get_boottime_seconds() > KSU_SAFE_MODE_WINDOW_SEC)\n"
        "        stop_input_hook();\n\n"
        "    if (safe_mode_flag && !warned) {\n"
        "        warned = true;\n"
        "        pr_info(\"safe mode active (volume key pressed during boot)\\n\");\n"
        "    }\n\n"
        "    return safe_mode_flag;\n}")
    # builtin 叫 stop_input_hook()，builtin-new 的 integration 文件叫
    # ksu_stop_input_hook_runtime()，按本文件里真实存在的符号选。
    stop_sym = ("ksu_stop_input_hook_runtime()"
                if "ksu_stop_input_hook_runtime" in t else "stop_input_hook()")
    body = body.replace("stop_input_hook();", stop_sym + ";")

    # 定义在文件后面，先补个前置声明，否则 -Werror=implicit-function-declaration 直接编挂。
    _name = stop_sym.split("(")[0]
    _anchor = t.index("static bool safe_mode_flag")
    if t.rfind("static void " + _name, 0, _anchor) == -1:
        t = t[:_anchor] + "static void %s(void);\n\n" % _name + t[_anchor:]
        print("[safe-mode] patched: %s forward decl" % _name)
    t2, n = pat.subn(lambda m: m.group(1) + body, t, count=1)
    must(n == 1, "ksu_is_safe_mode shape changed")
    t = t2
    print("[safe-mode] patched: ksu_is_safe_mode live read")

    write(ks, t)
    return True


def main():
    root = pathlib.Path(sys.argv[1]).resolve()
    kdir = root if (root / "runtime").is_dir() else root / "kernel"
    # builtin 编 runtime/ksud.c；builtin-new 的 unity build 只 include
    # runtime/ksud_integration.c，ksud.c 是死文件。两个都打，谁被编谁生效。
    targets = [kdir / "runtime/ksud_integration.c", kdir / "runtime/ksud.c"]
    hit = 0
    for ks in targets:
        if not ks.is_file():
            continue
        if not patch_file(ks, kdir):
            print(f"[safe-mode] {ks.name}: already patched")
            hit += 1
            continue
        hit += 1
    must(hit > 0, f"no ksud file under {kdir}/runtime")
    print("[safe-mode] done")


if __name__ == "__main__":
    main()
