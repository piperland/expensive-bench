#!/usr/bin/env bash
set -euo pipefail
# All payload files come from recorded, distro-installed binaries and headers.
# This image is temporary; never upload it to GitHub.
test $# -eq 2
disk="$1"
evidence="$2"
mkdir -p "$evidence"
test ! -e "$disk"
stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
python3 frontier/fixture.py --stage "$stage/root" --record "$evidence/fixture-packages.json"
sudo chroot --userspec="$(id -u):$(id -g)" "$stage/root" /bin/sh -eu -c '
export PATH=/usr/bin:/bin
cd /workspace
tar -xf /repo.tar
cd calc-repo
/usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc src/calc.c tests/test_calc.c -o test_calc
set +e
output=$(./test_calc); rc=$?
set -e
printf "%s\n" "$output"
test "$rc" -eq 1
case "$output" in *"FAIL pow(3,4)=3"*) ;; *) exit 2;; esac
cat > src/calc.c << EOF
#include "calc.h"
int64_t calc_add(int64_t a,int64_t b){return a+b;}
int64_t calc_mul(int64_t a,int64_t b){return a*b;}
int64_t calc_pow(int64_t b,uint32_t e){int64_t r=1;while(e--)r*=b;return r;}
EOF
/usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc src/calc.c tests/test_calc.c -o test_calc
/usr/bin/gcc -O2 -fno-use-linker-plugin -static-libgcc src/calc.c src/main.c -o calc
test "$(./test_calc)" = "TESTS_PASS:3/3"
test "$(./calc 3 4)" = "CALC_OUT:81"
echo FIXTURE_PREFLIGHT_PASS
' | tee "$evidence/fixture-preflight.log"
rm -rf "$stage/root/workspace/calc-repo"
find "$stage/root" -exec touch -h -d '@1700000000' {} +
# Fixed UUID/time, logical size, and hash; ext4 raw byte reproducibility is not asserted.
tmp="$disk.partial"
truncate -s 384M "$tmp"
E2FSPROGS_FAKE_TIME=1700000000 mkfs.ext4 -F -q -O ^has_journal -U 550e8400-e29b-41d4-a716-446655440000 -L expensive-agent -d "$stage/root" "$tmp"
e2fsck -fn "$tmp" | tee "$evidence/fixture-fsck.log"
mv "$tmp" "$disk"
sha256sum "$disk" | tee "$evidence/fixture.sha256"
