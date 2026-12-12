#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 VIKINGYFY

FEEDS_PATH="./feeds"
PACKAGE_PATH="./package"

#修补命令统一入口：FIX <名称> <守卫目录> <命令...>
#守卫目录不存在时直接跳过，保证在 bash -e 下不中断
FIX() {
	local NAME=$1
	local GUARD=$2
	shift 2

	[ -d "$GUARD" ] || [ -f "$GUARD" ] || return 0

	echo " "
	if "$@"; then
		echo "$NAME has been fixed!"
	else
		echo "$NAME fix failed; continuing!"
	fi
}

#关闭GnuTLS的TPM2自动探测，避免引入未声明的TSS2依赖
GNUTLS_FILE="$FEEDS_PATH/packages/libs/gnutls/Makefile"
FIX "gnutls" "$GNUTLS_FILE" sed -i '/package.mk/a CONFIGURE_ARGS += --without-tpm2' "$GNUTLS_FILE"

#从HomeProxy的conffiles(keep.d)移除dashboard，避免sysupgrade备份膨胀~8MB
HP_MK="$PACKAGE_PATH/packages/luci-app-homeproxy/Makefile"
FIX "homeproxy-keepd" "$HP_MK" sed -i '\|^/etc/homeproxy/dashboard/$|d' "$HP_MK"

#固化LuCI getFeatures 300s缓存，减少小内存路由器频繁探测进程/文件开销
patch_luci_features() {
	python3 - "$1" <<'PY'
import pathlib, re, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')
if '__feat_cache' in text:
    sys.exit(0)

m = re.search(r"^(import\s+\{[^}]*\}\s+from\s+'fs';)$", text, re.M)
if not m:
    sys.exit(1)
imp = m.group(1)
if 'writefile' not in imp:
    if 'readfile,' not in imp:
        sys.exit(1)
    text = text[:m.start(1)] + imp.replace('readfile,', 'readfile, writefile,', 1) + text[m.end(1):]

start_anchor = "\tgetFeatures: {\n\t\tcall: function() {\n"
end_anchor = "\n\t\t\treturn result;\n\t\t}\n\t},"
if start_anchor not in text:
    sys.exit(1)

idx = text.index(start_anchor)
end_idx = text.find(end_anchor, idx)
if end_idx == -1:
    sys.exit(1)

cache_read = (
    '\t\t\tconst __feat_cache = "/var/run/luci-features.json";\n'
    '\t\t\tlet __feat_cached = readfile(__feat_cache);\n'
    '\t\t\tif (__feat_cached) {\n'
    '\t\t\t\ttry {\n'
    '\t\t\t\t\tlet __feat_obj = json(__feat_cached);\n'
    '\t\t\t\t\tif (__feat_obj && __feat_obj.t && (time() - __feat_obj.t) < 300)\n'
    '\t\t\t\t\t\treturn __feat_obj.f;\n'
    '\t\t\t\t} catch (e) {}\n'
    '\t\t\t}\n'
)
cache_write = '\n\t\t\twritefile(__feat_cache, sprintf("%J", { t: time(), f: result }));'

block = text[idx:end_idx + len(end_anchor)]
block = block.replace(start_anchor, start_anchor + cache_read, 1)
block = block.replace(end_anchor, cache_write + end_anchor, 1)
path.write_text(text[:idx] + block + text[end_idx + len(end_anchor):], encoding='utf-8')
PY
}

LUCI_UCODE="$FEEDS_PATH/luci/modules/luci-base/root/usr/share/rpcd/ucode/luci"
FIX "luci-features-cache" "$LUCI_UCODE" patch_luci_features "$LUCI_UCODE"
