#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""exp 公用的小工具：统一输出格式，让终端里能看清楚每一步在做什么。"""

LINE = "=" * 64


def title(no, name):
    print()
    print(LINE)
    print("[%s] %s" % (no, name))
    print(LINE)


def kv(label, value):
    print("  %-8s : %s" % (label, value))


def show_checksec(elf):
    """打印和 pwntools 一模一样的 checksec 块（Arch/RELRO/Stack/NX/PIE/...）"""
    print("  ---- checksec ----")
    try:
        arch = "%s-%d-%s" % (elf.arch, elf.bits, elf.endian)
    except Exception:
        arch = str(getattr(elf, "arch", "?"))
    print("    Arch:       %s" % arch)
    try:
        text = elf.checksec()
    except Exception:
        text = "RELRO: %s" % getattr(elf, "relro", "?")
    for line in str(text).splitlines():
        if line.strip():
            print("    " + line)


def step(text):
    print()
    print("  >> %s" % text)


def note(text):
    print("     %s" % text)


def result(text):
    print()
    print("  ---- 程序输出 ----")
    print(text.strip())
    print()
    print("  ---- 判定 ----")
    ok = ("PWNED" in text) and ("uid=" in text)
    print("  %s" % ("成功：已拿到 shell（上面有 PWNED 与 uid 行）" if ok
                    else "失败：没有拿到 shell，检查偏移/地址"))
    print(LINE)
