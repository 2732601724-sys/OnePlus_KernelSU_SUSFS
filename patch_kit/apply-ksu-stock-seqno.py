#!/usr/bin/env python3
"""把 KernelSU 注入 sepolicy 后的 policy 序号钉回原生值（latest_granting = 1）。

背景（从 Maple 3.7.0 逆向得到的确切判定）：

  * selinuxfs 的 access 节点回包是 "allowed compute auditallow auditdeny seqno flags"，
    其中 seqno = avd.seqno = policy->latest_granting（6.6: ss/services.c avd_init()）。
  * 原生开机会话里 init 只 load 一次策略，所以 latest_granting == 1。
  * KSU 注入规则走 apply_kernelsu_rules() / ksu_apply_sepolicy_cmd()，
    两处都是 `pol->latest_granting = old_pol->latest_granting + 1;`
    -> 开机后立刻变 2，模块再推一次规则就变 3。
  * Maple 3.7.0 判定（SelinuxDirtySepolicyCompatibility / selinux_chunqiu）：
        avdSeqNo != 1  -> "重要: SELinux策略兼容异常"
        accessSeqno != 1 -> "注意: Selinux策略访问序号异常"
    两条红项都只依赖这一个数字。

改法：注入规则时不再自增，直接把 latest_granting 钉成 1，
avc_ss_reset / status 通知照旧（缓存照样刷新、规则照样生效），
但任何进程（app / app_zygote / root shell）读 access 节点看到的 seqno 都等于原生值 1。
"""
import pathlib
import re
import sys

MARK = "ksu stock seqno"
LOGMARK = "ksu: selinux rules applied"

OLD_ASSIGN = "pol->latest_granting = old_pol->latest_granting + 1;"
NEW_ASSIGN = ("pol->latest_granting = 1; // " + MARK + ": keep avd.seqno == 1 like a single stock load")


def read(p):
    return p.read_text(encoding="utf-8", errors="surrogateescape")


def write(p, s):
    p.write_text(s, encoding="utf-8", errors="surrogateescape")


def must(cond, msg):
    if not cond:
        print("[" + MARK + "] FAIL:", msg)
        sys.exit(1)


def main():
    root = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    target = None
    for cand in [root / "selinux" / "rules.c", root / "kernel" / "selinux" / "rules.c"]:
        if cand.is_file():
            target = cand
            break
    must(target is not None, "kernel/selinux/rules.c not found under %s" % root)

    text = read(target)
    must("latest_granting" in text, "no latest_granting in rules.c")
    must("apply_kernelsu_rules" in text, "rules.c does not look like KernelSU sepolicy injector")

    hits = text.count(OLD_ASSIGN)
    must(hits >= 1, "expected `%s` not found" % OLD_ASSIGN)

    text = text.replace(OLD_ASSIGN, NEW_ASSIGN)

    # 兜底：万一上游换了写法（old->latest_granting + 1 / latest_granting++）也一起钉住
    text = re.sub(
        r"pol->latest_granting\s*=\s*[A-Za-z_][A-Za-z0-9_]*->latest_granting\s*\+\s*1\s*;",
        NEW_ASSIGN,
        text,
    )
    text = re.sub(
        r"(pol->latest_granting\s*=\s*)old_pol->latest_granting\s*\+\s*1(\s*;)",
        r"\g<1>1\g<2>",
        text,
    )

    # 注入完成后留一条内核日志，便于用 strings 核对 Image 里确实进了这个补丁
    if LOGMARK not in text:
        anchor = "reset_avc_cache(pol->latest_granting);"
        must(text.count(anchor) >= 1, "reset_avc_cache(pol->latest_granting) anchor missing")
        text = text.replace(
            anchor,
            anchor + '\n\tpr_info("' + LOGMARK + '\\n");',
            1,
        )
        anchor2 = "reset_avc_cache(pol->latest_granting);"
        # 第二处（运行时 push 规则）也加一条
        idx = text.find(anchor2, text.find(anchor2) + len(anchor2))
        if idx != -1:
            text = (
                text[: idx + len(anchor2)]
                + '\n\tpr_info("' + LOGMARK + '\\n");'
                + text[idx + len(anchor2):]
            )

    write(target, text)

    out = read(target)
    must("old_pol->latest_granting + 1" not in out, "still increments latest_granting somewhere")
    must(MARK in out, "marker missing after patch")
    must(LOGMARK in out, "log marker missing after patch")
    print("[" + MARK + "] patched:", target, "(assignments fixed: %d)" % hits)


if __name__ == "__main__":
    main()
