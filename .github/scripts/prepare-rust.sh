#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 VIKINGYFY

set -euo pipefail

RUST_FEED="$PWD/feeds/packages/lang/rust"
RUST_MAKEFILE="$RUST_FEED/Makefile"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
REPORT_DIR="${GITHUB_WORKSPACE:-$PWD}/build-reports"
mkdir -p "$REPORT_DIR"

# Skip runner Rust toolchain setup when no selected package in .config
# depends (directly or transitively via Build-Depends) on rust/host.
# Fail open (prepare Rust) if .config or tmp/.packageinfo is absent.
NEED_RUST=$(python3 - <<'PY'
import pathlib, re

cfg_path = pathlib.Path('.config')
pkginfo_path = pathlib.Path('tmp/.packageinfo')

if not cfg_path.is_file() or not pkginfo_path.is_file():
    print('yes:metadata-missing')
    raise SystemExit(0)

selected = set()
for line in cfg_path.read_text(encoding='utf-8', errors='replace').splitlines():
    m = re.match(r'^CONFIG_PACKAGE_([A-Za-z0-9+_.-]+)=[ym]$', line)
    if m:
        selected.add(m.group(1))

if 'rust' in selected or 'cargo' in selected:
    print('yes:direct-rust-package')
    raise SystemExit(0)

# Parse Source-Makefile stanzas and their Build-Depends + Package names.
stanzas = []
cur = None
for line in pkginfo_path.read_text(encoding='utf-8', errors='replace').splitlines():
    if line.startswith('Source-Makefile:'):
        makefile = line.split(':', 1)[1].strip()
        # e.g. feeds/packages/net/shadowsocks-rust/Makefile -> shadowsocks-rust
        src_name = pathlib.PurePosixPath(makefile).parent.name
        cur = {'makefile': makefile, 'src': src_name, 'deps': set(), 'pkgs': set()}
        stanzas.append(cur)
    elif cur is None:
        continue
    elif line.startswith('Build-Depends:') or line.startswith('Build-Depends/host:'):
        raw = line.split(':', 1)[1]
        for tok in raw.split():
            # Strip conditional prefixes (PACKAGE_foo:rust/host), leading '+', and '@arch'
            tok = tok.split(':')[-1].lstrip('+').split('@', 1)[0]
            if tok:
                cur['deps'].add(tok)
    elif line.startswith('Package:'):
        cur['pkgs'].add(line.split(':', 1)[1].strip())

rust_tokens = {'rust', 'rust/host'}
changed = True
while changed:
    changed = False
    for st in stanzas:
        if st['src'] in rust_tokens:
            continue
        if any(d in rust_tokens or d.removesuffix('/host') in rust_tokens for d in st['deps']):
            rust_tokens.add(st['src'])
            rust_tokens.add(st['src'] + '/host')
            for pkg in st['pkgs']:
                rust_tokens.add(pkg)
                rust_tokens.add(pkg + '/host')
            changed = True

rust_pkgs = set()
for st in stanzas:
    if st['src'] in rust_tokens:
        rust_pkgs.update(st['pkgs'])

matched = sorted(selected & rust_pkgs)
if matched:
    print('yes:' + ','.join(matched[:5]))
    raise SystemExit(0)

# Fallback: scan Source-Makefiles of selected packages for direct rust-package.mk / rust/host references.
for st in stanzas:
    if not (selected & st['pkgs']):
        continue
    mk_path = pathlib.Path(st['makefile'])
    if mk_path.is_file():
        mk_text = mk_path.read_text(encoding='utf-8', errors='replace')
        if 'rust-package.mk' in mk_text or 'rust/host' in mk_text:
            print('yes:makefile:' + st['src'])
            raise SystemExit(0)

print('no')
PY
)

if [ "$NEED_RUST" = "no" ]; then
	echo "No Rust-dependent packages selected in .config; skipping Rust toolchain setup." | tee "$REPORT_DIR/rust-toolchain.txt"
	exit 0
fi
echo "Rust toolchain required ($NEED_RUST)"

# Ask the feed for its target triple so CI and OpenWrt use the same mapping.
RUST_TARGET=$(make --no-print-directory -s -f - TOPDIR="$PWD" ci-rust-target <<'MAKE'
include $(TOPDIR)/rules.mk
include $(TOPDIR)/feeds/packages/lang/rust/rust-values.mk
.PHONY: ci-rust-target
ci-rust-target:
	@printf '%s\n' '$(RUSTC_TARGET_ARCH)'
MAKE
)
RUSTUP_BIN=$(command -v rustup || true)
if [ -z "$RUSTUP_BIN" ]; then
	for candidate in "$HOME/.cargo/bin/rustup" /usr/bin/rustup; do
		if [ -x "$candidate" ]; then RUSTUP_BIN=$candidate; break; fi
	done
fi
if [ -z "$RUSTUP_BIN" ]; then
	echo "rustup is missing from the GitHub runner" >&2
	exit 1
fi
PATH="$(dirname "$RUSTUP_BIN"):$PATH"
export PATH
RUST_TOOLCHAIN=$(rustup show active-toolchain | awk '{print $1}')
printf 'Rust toolchain: %s\nRust target: %s\n' "$RUST_TOOLCHAIN" "$RUST_TARGET" | tee "$REPORT_DIR/rust-toolchain.txt"

rustup target add --toolchain "$RUST_TOOLCHAIN" "$RUST_TARGET"
RUST_ROOT=$(rustup run "$RUST_TOOLCHAIN" rustc --print sysroot)
test -d "$RUST_ROOT/lib/rustlib/$RUST_TARGET/lib"
for tool in cargo rustc rustdoc; do
	test -x "$RUST_ROOT/bin/$tool"
done

# Replace the source bootstrap before OpenWrt expands its host build rules.
{
	printf 'CI_RUST_ROOT:=%s\n' "$RUST_ROOT"
	cat "$SCRIPT_DIR/rust-prebuilt.mk"
} > "$RUST_FEED/ci-prebuilt.mk"
# shellcheck disable=SC2016 # Match the literal Make expression.
sed -i '/^include \.\/ci-prebuilt.mk$/d; /^$(eval $(call HostBuild))$/i include ./ci-prebuilt.mk' "$RUST_MAKEFILE"
grep -Fxq 'include ./ci-prebuilt.mk' "$RUST_MAKEFILE"

"$RUST_ROOT/bin/rustc" --version | tee -a "$REPORT_DIR/rust-toolchain.txt"
echo "Using runner Rust $RUST_TOOLCHAIN for $RUST_TARGET" | tee -a "$REPORT_DIR/rust-toolchain.txt"
sha256sum "$RUST_MAKEFILE" >> "$REPORT_DIR/rust-toolchain.txt"
