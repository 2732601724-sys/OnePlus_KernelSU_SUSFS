#!/usr/bin/env python3
"""把 builtin-new 上游的 selinux context/access 写钩子改回"原生语义"。

上游写法（feature/selinux_hide.c, ksu_selinux_transaction_write）对 app uid 做了两件事：

1. 遇到含 su/ksu 的 context 串，把 buf 换成 current->mm->start_stack 这个野指针，
   让写直接 -EFAULT 失败；
2. access 写成功后把 select 回来的 avd_seqno 硬钉成 1。

Maple 正是按 errno 和 seqno 打分的，于是拿到：
  重要: SELinux策略兼容异常   （-EFAULT 不是原生的 -EINVAL）
  注意: SELinux策略访问序号异常（seqno 永远 1，不递增）

改法（与 builtin 时期那版 354 全绿的语义一致）：
  - su/ksu context 串 → 直接 return -EINVAL，和原生拒非法上下文的错误码一致；
  - 其余一律透传原生返回值，不再改写 avd_seqno。
"""
import pathlib
import re
import sys

MARK = "patched: selinux native semantics"


def read(p):
    return p.read_text(encoding="utf-8", errors="surrogateescape")


def write(p, s):
    p.write_text(s, encoding="utf-8", errors="surrogateescape")


def must(c, m):
    if not c:
        print("[selinux-native] FAIL:", m)
        sys.exit(1)


def patch_file(f):
    t = read(f)
    if MARK in t:
        return False

    # 1) 野指针 → -EINVAL
    pat = re.compile(
        r'([ \t]*)if \(ksu_should_destroy_context\(kbuf, len\)\) \{\r?\n'
        r'[ \t]*pr_info\([^\n]*\);\r?\n'
        r'[ \t]*buf = \(const char __user \*\)current->mm->start_stack;\r?\n'
        r'[ \t]*\}',
        re.M)
    m = pat.search(t)
    must(m, "context destroy branch not found")
    ind = m.group(1)
    repl = (f'{ind}if (ksu_should_destroy_context(kbuf, len)) {{\n'
            f'{ind}\t/* {MARK}: 原生也是 -EINVAL, 不是把 buf 换成野指针后的 -EFAULT */\n'
            f'{ind}\treturn -EINVAL;\n'
            f'{ind}}}')
    t = t[:m.start()] + repl + t[m.end():]
    print(f"[selinux-native] {f.name}: su context -> -EINVAL")

    # 2) 去掉 avd_seqno 改写：从 ino != SEL_ACCESS 判断到函数末尾的 return ret
    pat2 = re.compile(
        r'([ \t]*)if \(ino != SEL_ACCESS\)\r?\n'
        r'[ \t]*return ret;\r?\n'
        r'[\s\S]*?'
        r'([ \t]*)return ret;\r?\n'
        r'\r?\n'
        r'skip_destroy:',
        re.M)
    m2 = pat2.search(t)
    must(m2, "seqno rewrite block not found")
    ind2 = m2.group(1)
    repl2 = (f'{ind2}/* {MARK}: 不再改写 avd_seqno, 原样交还原生结果 */\n'
             f'{ind2}return ret;\n'
             f'\n'
             f'skip_destroy:')
    t = t[:m2.start()] + repl2 + t[m2.end():]
    print(f"[selinux-native] {f.name}: avd_seqno passthrough")

    write(f, t)
    return True


def main():
    root = pathlib.Path(sys.argv[1]).resolve()
    kdir = root if (root / "feature").is_dir() else root / "kernel"
    f = kdir / "feature/selinux_hide.c"
    must(f.is_file(), f"{f} missing")
    if patch_file(f):
        print("[selinux-native] done")
    else:
        print("[selinux-native] skip: already patched")


if __name__ == "__main__":
    main()
