#!/bin/sh
# Compiles mark.bpf.c with clang 18 into the file named in $1; without one, checks that mark.bpf.o is what it compiles to.
set -eu
if [ $# = 1 ]; then
    case $1 in /*) out=$1 ;; *) out=$PWD/$1 ;; esac
else
    out=$(mktemp)
    trap 'rm -f "$out"' EXIT
fi
cd "$(dirname "$0")"
clang-18 -O2 -g -Wall -Werror -target bpfel -mcpu=v3 -ffile-prefix-map="$PWD"=. -fdebug-compilation-dir=. -c mark.bpf.c -o "$out"
llvm-strip-18 -g "$out"
[ $# = 1 ] || cmp "$out" mark.bpf.o
