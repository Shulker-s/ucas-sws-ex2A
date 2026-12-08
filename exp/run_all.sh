#!/bin/bash
# 一键演示：依次运行全部 exp（录制演示视频时直接执行本脚本即可）
#   ./run_all.sh          运行全部
#   ./run_all.sh ret2text 只运行指定题目
set -u
export PYTHONWARNINGS=ignore
export PWNLIB_NOTERM=1
cd "$(dirname "$0")" || exit 1

CASES="ret2text ret2shellcode ret2syscall ret2libc1 ret2libc2 ret2libc3 ret2csu ret2dlresolve"
if [ $# -ge 1 ]; then CASES="$*"; fi

for c in $CASES; do
  echo
  echo "================================================================"
  echo "  $c"
  echo "================================================================"
  python3 "exp_${c}.py" 2>&1 | sed -e 's/^\x1b\[[0-9;]*m//g'
  echo
  sleep 1
done
