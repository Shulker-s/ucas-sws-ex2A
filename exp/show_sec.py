#!/usr/bin/env python3
# 录屏用：一次性打印 8 道题的保护属性总览
import os
from pwn import *

context.log_level = 'error'
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

cases = ["ret2text", "ret2shellcode", "ret2syscall", "ret2libc1",
         "ret2libc2", "ret2libc3", "ret2csu", "ret2dlresolve"]

hdr = "%-14s %-8s %-16s %-5s %-5s %s" % ("题目", "位数", "RELRO", "NX", "PIE", "Canary")
print(hdr)
print("-" * 66)
for c in cases:
    e = ELF(os.path.join(c, c), checksec=False)
    is_static = e.get_section_by_name(".dynamic") is None
    canary = "yes" if (e.canary and not is_static) else "no"
    print("%-14s %-8s %-16s %-5s %-5s %s" % (
        c,
        "%d-bit" % e.bits,
        e.relro + " RELRO",
        "on" if e.nx else "off",
        "on" if e.pie else "off",
        canary,
    ))
print("\n注：ret2syscall 为静态链接，checksec 会因 libc 里的 __stack_chk_fail 符号误报 Canary；")
print("    实际编译时已用 -fno-stack-protector 关闭，运行中也不会出现 stack smashing。")
