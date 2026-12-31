#!/bin/sh
# Run from tests/ with x86-64 GCC and GNU binutils.
set -eu
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
cc=${CC:-gcc}
set -- -std=c99 -O2 -I../libke -I. -DKE_STRICT_CHECK -DKE_FREESTANDING \
    '-DKE_PLATFORM_HEADER="freestanding/adapter.h"'
for src in ../libke/ke/*.c; do
    "$cc" "$@" -ffreestanding -fno-builtin -fno-stack-protector -fno-pie \
        -mgeneral-regs-only -mno-red-zone -nostdinc \
        -isystem "$("$cc" -print-file-name=include)" \
        -c "$src" -o "$dir/$(basename "$src" .c).o"
done
ld -r "$dir"/*.o -o "$dir/libke.o"
nm -u "$dir/libke.o" > "$dir/undefined"
if test -s "$dir/undefined"; then
    cat "$dir/undefined" >&2
    exit 1
fi
echo "No undefined symbols in libke.o"

# Keep the test runner hosted. Only the library objects are freestanding.
for src in test_*.c; do
    "$cc" "$@" -no-pie "$src" "$dir/libke.o" -o "$dir/run"
    KE_AUDIT=1 "$dir/run"
done
