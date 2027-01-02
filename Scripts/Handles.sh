#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 VIKINGYFY

set -euo pipefail

FEEDS_PATH="./feeds"
PACKAGE_PATH="./package"

# 必选修补入口：FIX_REQUIRED <名称> <目标路径> <命令...>
# 目标文件缺失或修补命令失败时立即中止编译，避免关键护栏静默失效
FIX_REQUIRED() {
	local NAME=$1
	local TARGET=$2
	shift 2

	if [ ! -e "$TARGET" ]; then
		echo "Error: $NAME target not found: $TARGET" >&2
		exit 1
	fi

	echo " "
	if "$@"; then
		echo "$NAME has been fixed!"
	else
		echo "Error: $NAME fix failed!" >&2
		exit 1
	fi
}

# 可选修补入口：目标不存在时跳过，存在时必须修补成功
FIX_IF_PRESENT() {
	local NAME=$1
	local TARGET=$2
	shift 2

	[ -e "$TARGET" ] || return 0
	FIX_REQUIRED "$NAME" "$TARGET" "$@"
}

# 关闭GnuTLS的TPM2自动探测，避免引入未声明的TSS2依赖
patch_gnutls() {
	local FILE=$1
	if ! grep -Fq -- '--without-tpm2' "$FILE"; then
		sed -i '/package\.mk/a CONFIGURE_ARGS += --without-tpm2' "$FILE"
	fi
	grep -Fq -- '--without-tpm2' "$FILE"
}

GNUTLS_FILE="$FEEDS_PATH/packages/libs/gnutls/Makefile"
FIX_IF_PRESENT "gnutls" "$GNUTLS_FILE" patch_gnutls "$GNUTLS_FILE"

# 修正shadowsocks-rust 1.24.0在OpenWrt核心tools/rust下的确定性vendor tarball校验值（PKG_VENDOR_HASH源码校验保持不变）
patch_shadowsocks_rust_vendor_hash() {
	python3 - "$1" <<'PY'
import pathlib, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')
old_hash = 'PKG_HASH:=27ab5b2afac5dbd037e08767efada6ca38a6a64e72ce05358f7ca7fe9e4ca895'
new_hash = 'PKG_HASH:=542396b6facd6af130920fe792a57df2c6d8be08e5eadcf5e87806ee4d6c30f9'

if 'PKG_VERSION:=1.24.0\n' not in text or 'PKG_SOURCE_PROTO:=cargo-vendor-github\n' not in text:
    sys.exit(0)
if new_hash in text:
    sys.exit(0)
if old_hash not in text:
    sys.exit(0)

path.write_text(text.replace(old_hash, new_hash, 1), encoding='utf-8')
PY
}

SSRUST_MK="$FEEDS_PATH/packages/net/shadowsocks-rust/Makefile"
FIX_IF_PRESENT "shadowsocks-rust-vendor-hash" "$SSRUST_MK" patch_shadowsocks_rust_vendor_hash "$SSRUST_MK"

# 从HomeProxy的conffiles(keep.d)移除dashboard，避免sysupgrade备份膨胀~8MB
patch_homeproxy_keepd() {
	local FILE=$1
	grep -Fq 'conffiles' "$FILE"
	sed -i -E '\|^[[:space:]]*/etc/homeproxy/dashboard(/.*)?[[:space:]]*$|d' "$FILE"
	! grep -Eq '/etc/homeproxy/dashboard' "$FILE"
}

HP_MK="$PACKAGE_PATH/packages/luci-app-homeproxy/Makefile"
FIX_REQUIRED "homeproxy-keepd" "$HP_MK" patch_homeproxy_keepd "$HP_MK"

# 按dashboard_enabled开关按需更新Dashboard，并避免更新失败留下dashboard.old.*残骸：
# 1) 不预建空$DASHBOARD_DIR，仅在dashboard_enabled=1时检查/下载Dashboard
# 2) $DASHBOARD_DIR不存在时允许直接首次安装；mv备份失败时自动清理半截备份目录
patch_homeproxy_update_resources() {
	python3 - "$1" <<'PY'
import pathlib, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')

marker = 'skipped (dashboard_enabled != 1).'
if marker in text:
    sys.exit(0)

old_install = (
    '\tif ! mv "$DASHBOARD_DIR" "$backup_dir"; then\n'
    '\t\tINSTALL_ERROR="failed to back up the current files."\n'
    '\t\treturn 1\n'
    '\tfi\n'
    '\tif ! mv "$DASHBOARD_STAGE" "$DASHBOARD_DIR"; then\n'
    '\t\tif mv "$backup_dir" "$DASHBOARD_DIR"; then\n'
    '\t\t\tINSTALL_ERROR="failed to install version $version. Previous files restored."\n'
    '\t\telse\n'
    '\t\t\tINSTALL_ERROR="failed to install version $version and restore the previous files. Backup retained in $backup_dir."\n'
    '\t\tfi\n'
    '\t\treturn 1\n'
    '\tfi\n'
    '\trm -rf "$backup_dir" || resource_log dashboard "could not remove backup at $backup_dir."\n'
)
new_install = (
    '\tlocal had_existing=0\n'
    '\tif [ -e "$DASHBOARD_DIR" ]; then\n'
    '\t\thad_existing=1\n'
    '\t\tif ! mv "$DASHBOARD_DIR" "$backup_dir"; then\n'
    '\t\t\trm -rf "$backup_dir"\n'
    '\t\t\tINSTALL_ERROR="failed to back up the current files."\n'
    '\t\t\treturn 1\n'
    '\t\tfi\n'
    '\tfi\n'
    '\tif ! mv "$DASHBOARD_STAGE" "$DASHBOARD_DIR"; then\n'
    '\t\tif [ "$had_existing" -eq 1 ]; then\n'
    '\t\t\tif mv "$backup_dir" "$DASHBOARD_DIR"; then\n'
    '\t\t\t\tINSTALL_ERROR="failed to install version $version. Previous files restored."\n'
    '\t\t\telse\n'
    '\t\t\t\tINSTALL_ERROR="failed to install version $version and restore the previous files. Backup retained in $backup_dir."\n'
    '\t\t\tfi\n'
    '\t\telse\n'
    '\t\t\tINSTALL_ERROR="failed to install version $version."\n'
    '\t\tfi\n'
    '\t\treturn 1\n'
    '\tfi\n'
    '\t[ "$had_existing" -eq 0 ] || rm -rf "$backup_dir" || resource_log dashboard "could not remove backup at $backup_dir."\n'
)
if old_install not in text:
    sys.exit(1)
text = text.replace(old_install, new_install, 1)

old_mkdir = 'mkdir -p "$RESOURCES_DIR" "$DASHBOARD_DIR" || finish 1 staging_failed\n'
new_mkdir = 'mkdir -p "$RESOURCES_DIR" || finish 1 staging_failed\n'
if old_mkdir not in text:
    sys.exit(1)
text = text.replace(old_mkdir, new_mkdir, 1)

old_call = 'update_resource dashboard "$DASHBOARD_SOURCE" "$DASHBOARD_VERSION_URL"\n'
new_call = (
    'if [ "$(uci -q get homeproxy.config.dashboard_enabled)" = 1 ]; then\n'
    '\tupdate_resource dashboard "$DASHBOARD_SOURCE" "$DASHBOARD_VERSION_URL"\n'
    'else\n'
    '\tresource_log dashboard "skipped (dashboard_enabled != 1)."\n'
    'fi\n'
)
if old_call not in text:
    sys.exit(1)
text = text.replace(old_call, new_call, 1)

path.write_text(text, encoding='utf-8')
PY
}

HP_UPDATE_RES="$PACKAGE_PATH/packages/luci-app-homeproxy/root/etc/homeproxy/scripts/update_resources.sh"
FIX_REQUIRED "homeproxy-update-resources" "$HP_UPDATE_RES" patch_homeproxy_update_resources "$HP_UPDATE_RES"

# 修复uci-defaults对/etc/homeproxy/dashboard无条件chmod -R，避免在SquashFS+overlayfs上触发8MB整目录copy-up
patch_homeproxy_uci_defaults() {
	python3 - "$1" <<'PY'
import pathlib, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')

marker = 'find /etc/homeproxy/dashboard -type d ! -perm -0555'
if marker in text:
    sys.exit(0)

old = (
    'rm -f /etc/homeproxy/dashboard/.etag\n'
    '[ ! -d /etc/homeproxy/dashboard ] || chmod -R a+rX /etc/homeproxy/dashboard\n'
)
new = (
    '[ ! -e /etc/homeproxy/dashboard/.etag ] || rm -f /etc/homeproxy/dashboard/.etag\n'
    'if [ -d /etc/homeproxy/dashboard ]; then\n'
    '\tfind /etc/homeproxy/dashboard -type d ! -perm -0555 -exec chmod a+rx {} +\n'
    '\tfind /etc/homeproxy/dashboard -type f ! -perm -0444 -exec chmod a+r {} +\n'
    'fi\n'
)
if old not in text:
    sys.exit(1)

path.write_text(text.replace(old, new, 1), encoding='utf-8')
PY
}

HP_UCI_DEFAULTS="$PACKAGE_PATH/packages/luci-app-homeproxy/root/etc/uci-defaults/luci-homeproxy"
FIX_REQUIRED "homeproxy-uci-defaults" "$HP_UCI_DEFAULTS" patch_homeproxy_uci_defaults "$HP_UCI_DEFAULTS"

# 剥离ROM内置的~8.2MB HomeProxy Dashboard静态文件（为128MB NAND设备释放~6.5MB /overlay总容量）
# 如后续手动开启dashboard_enabled=1，执行资源更新时会自动下载并激活
patch_homeproxy_strip_dashboard() {
	local HP_DIR=$1
	local DASH_DIR="$HP_DIR/dashboard"
	local UPDATER="$HP_DIR/scripts/update_resources.sh"

	if [ -d "$DASH_DIR" ]; then
		[ -s "$DASH_DIR/index.html" ] || return 1
		rm -rf "$DASH_DIR"
		[ ! -e "$DASH_DIR" ]
	else
		grep -Fq 'skipped (dashboard_enabled != 1).' "$UPDATER"
	fi
}

HP_ROOT_DIR="$PACKAGE_PATH/packages/luci-app-homeproxy/root/etc/homeproxy"
FIX_REQUIRED "homeproxy-strip-dashboard" "$HP_ROOT_DIR" patch_homeproxy_strip_dashboard "$HP_ROOT_DIR"

# 固化HomeProxy init.d护栏：
# 1) 全平台禁core dump（core="0"），防止崩溃写爆tmpfs/RAM
# 2) 低内存设备（MemTotal < 600000 kB，如AX6/360v6）自动施加GOMEMLIMIT与GOGC=50
patch_homeproxy_init() {
	python3 - "$1" <<'PY'
import pathlib, re, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')

core_pat = re.compile(r'procd_set_param limits core=(?:"unlimited"|unlimited) nofile="1000000 1000000"')
core_rep = 'procd_set_param limits core="0" nofile="1000000 1000000"'
if core_pat.search(text):
    text, n = core_pat.subn(core_rep, text)
    if n < 1:
        sys.exit(1)
elif core_rep not in text:
    sys.exit(1)
if re.search(r'limits\s+core=(?:"unlimited"|unlimited)', text):
    sys.exit(1)

if 'GOMEMLIMIT=32MiB' not in text:
    fn_anchor = 'register_instances() {\n\tlocal role path cert binary_revision\n'
    fn_inject = (
        '\tlocal mem_total_kb\n'
        '\tmem_total_kb="$(awk \'/^MemTotal:/ {print $2; exit}\' /proc/meminfo 2>/dev/null || echo 0)"\n'
    )
    if fn_anchor not in text:
        sys.exit(1)
    text = text.replace(fn_anchor, fn_anchor + fn_inject, 1)

    env_anchor = '\t\tprocd_set_param env "HOMEPROXY_BINARY_REVISION=$binary_revision"\n'
    env_inject = (
        '\t\tif [ "${mem_total_kb:-0}" -gt 0 ] && [ "${mem_total_kb:-0}" -lt 600000 ]; then\n'
        '\t\t\tif [ "$role" = "c" ]; then\n'
        '\t\t\t\tprocd_append_param env "GOMEMLIMIT=32MiB" "GOGC=50"\n'
        '\t\t\telse\n'
        '\t\t\t\tprocd_append_param env "GOMEMLIMIT=24MiB" "GOGC=50"\n'
        '\t\t\tfi\n'
        '\t\tfi\n'
    )
    if env_anchor not in text:
        sys.exit(1)
    text = text.replace(env_anchor, env_anchor + env_inject, 1)

path.write_text(text, encoding='utf-8')
PY
}

HP_INIT="$PACKAGE_PATH/packages/luci-app-homeproxy/root/etc/init.d/homeproxy"
FIX_REQUIRED "homeproxy-init" "$HP_INIT" patch_homeproxy_init "$HP_INIT"

# 固化EasyTier init.d护栏：
# 1) 禁core dump（core="0"）
# 2) 内置日志截断阈值由5120KB下调至512KB，适配小内存路由器
patch_easytier_init() {
	python3 - "$1" <<'PY'
import pathlib, re, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')

core_old = 'procd_set_param limits core="unlimited"'
core_new = 'procd_set_param limits core="0"'
if core_old in text:
    text = text.replace(core_old, core_new)
elif core_new not in text:
    sys.exit(1)
if re.search(r'limits\s+core=(?:"unlimited"|unlimited)', text):
    sys.exit(1)

log_old = r'if [ \$LOG_SIZE -gt 5120 ]; then'
log_new = r'if [ \$LOG_SIZE -gt 512 ]; then'
if log_old in text:
    text = text.replace(log_old, log_new)
elif log_new not in text:
    sys.exit(1)
if '-gt 5120' in text:
    sys.exit(1)

path.write_text(text, encoding='utf-8')
PY
}

ET_INIT="$PACKAGE_PATH/luci-app-easytier/luci-app-easytier/root/etc/init.d/easytier"
FIX_REQUIRED "easytier-init" "$ET_INIT" patch_easytier_init "$ET_INIT"

# zram-swap默认算法优先使用zstd（内核支持时），否则回退lzo
patch_zram_init() {
	python3 - "$1" <<'PY'
import pathlib, sys

path = pathlib.Path(sys.argv[1])
text = path.read_text(encoding='utf-8')

marker = 'grep -qw zstd "/sys/block/$( basename "$dev" )/comp_algorithm"'
if marker in text:
    sys.exit(0)

old = (
    '\tif [ -z "$zram_comp_algo" ]; then\n'
    '\t\t# default to lzo, which is always available\n'
    '\t\tzram_comp_algo="lzo"\n'
    '\tfi\n'
)
new = (
    '\tif [ -z "$zram_comp_algo" ]; then\n'
    '\t\t# prefer zstd when supported by the kernel zram module, else lzo\n'
    '\t\tif grep -qw zstd "/sys/block/$( basename "$dev" )/comp_algorithm"; then\n'
    '\t\t\tzram_comp_algo="zstd"\n'
    '\t\telse\n'
    '\t\t\tzram_comp_algo="lzo"\n'
    '\t\tfi\n'
    '\tfi\n'
)
if old not in text:
    sys.exit(1)

path.write_text(text.replace(old, new, 1), encoding='utf-8')
PY
}

ZRAM_INIT="$PACKAGE_PATH/system/zram-swap/files/zram.init"
FIX_REQUIRED "zram-init" "$ZRAM_INIT" patch_zram_init "$ZRAM_INIT"

# 固化LuCI getFeatures 300s缓存，减少小内存路由器频繁探测进程/文件开销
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
FIX_REQUIRED "luci-features-cache" "$LUCI_UCODE" patch_luci_features "$LUCI_UCODE"
