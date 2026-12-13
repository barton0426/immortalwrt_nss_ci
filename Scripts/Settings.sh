#!/bin/bash
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 VIKINGYFY

#移除luci-app-attendedsysupgrade
find ./feeds/luci/collections/ -type f -name "Makefile" -exec sed -i "/attendedsysupgrade/d" {} +
#修改默认主题
if [ "$WRT_THEME" != "bootstrap" ]; then
	find ./feeds/luci/collections/ -type f -name "Makefile" -exec sed -i "s/luci-theme-bootstrap/luci-theme-$WRT_THEME/g" {} +
fi
#修改immortalwrt.lan关联IP
find ./feeds/luci/modules/luci-mod-system/ -type f -name "flash.js" -exec sed -i "s/192\.168\.[0-9]*\.[0-9]*/$WRT_IP/g" {} +
#添加编译日期标识
find ./feeds/luci/modules/luci-mod-status/ -type f -name "10_system.js" -exec sed -i "s/(\(luciversion || ''\))/(\1) + (' \/ $WRT_MARK-$WRT_DATE')/g" {} +

#修改默认WIFI账号密码
WIFI_UC="./package/network/config/wifi-scripts/files/lib/wifi/mac80211.uc"
ROUTER_TOOL="./package/emortal/luci-app-router-tool/root/etc/config/router-tool"
for file in "$ROUTER_TOOL" "$WIFI_UC"; do
	[ -f "$file" ] && sed -i "s/ssid '.*'/ssid '$WRT_SSID'/g; s/key '.*'/key '$WRT_WORD'/g" "$file"
done

CFG_FILE="./package/base-files/files/bin/config_generate"
#修改默认IP地址
sed -i "s/192\.168\.[0-9]*\.[0-9]*/$WRT_IP/g" $CFG_FILE
#修改默认主机名
sed -i "s/hostname='.*'/hostname='$WRT_NAME'/g" $CFG_FILE

#配置文件修改
# 注意：luci / luci-light 等 meta 包在 owrt 分支上会被
# make defconfig 静默丢弃，只能显式声明所有核心组件
echo "CONFIG_PACKAGE_luci-base=y" >> ./.config
echo "CONFIG_PACKAGE_luci-mod-admin-full=y" >> ./.config
echo "CONFIG_PACKAGE_luci-mod-network=y" >> ./.config
echo "CONFIG_PACKAGE_luci-mod-status=y" >> ./.config
echo "CONFIG_PACKAGE_luci-mod-system=y" >> ./.config
echo "CONFIG_PACKAGE_luci-app-firewall=y" >> ./.config
echo "CONFIG_PACKAGE_luci-proto-ppp=y" >> ./.config
echo "CONFIG_PACKAGE_luci-proto-ipv6=y" >> ./.config
echo "CONFIG_PACKAGE_rpcd-mod-rrdns=y" >> ./.config
echo "CONFIG_PACKAGE_uhttpd=y" >> ./.config
echo "CONFIG_PACKAGE_uhttpd-mod-ubus=y" >> ./.config
echo "CONFIG_LUCI_LANG_zh_Hans=y" >> ./.config
echo "CONFIG_PACKAGE_luci-theme-$WRT_THEME=y" >> ./.config
if [ "$WRT_THEME" != "bootstrap" ]; then
	echo "CONFIG_PACKAGE_luci-app-$WRT_THEME=y" >> ./.config
	echo "CONFIG_PACKAGE_luci-app-$WRT_THEME-config=y" >> ./.config
fi

#ARMSR Docker容器复用宿主内核：移除GENERAL.txt显式追加的kmod，保留PRIVATE.txt/WRT_PACKAGE显式覆盖与make defconfig自动依赖
if [[ "${WRT_TARGET^^}" == *"ARMSR"* ]]; then
	sed -i '/^CONFIG_PACKAGE_kmod-/d' ./.config
	echo "armsr explicit kmods trimmed from .config!"
fi

#引入私有扩展配置
if [ -f "$GITHUB_WORKSPACE/Config/PRIVATE.txt" ]; then
	echo "Applying private configurations from PRIVATE.txt..."
	cat $GITHUB_WORKSPACE/Config/PRIVATE.txt >> ./.config
fi

#手动调整的插件
if [ -n "$WRT_PACKAGE" ]; then
	echo -e "$WRT_PACKAGE" >> ./.config
fi

#ARMSR平台调整 - 移除kmod-thunderx-net（上游package定义已删除，但Device/Packages仍引用）
#并为Docker容器内dnsmasq固化nofile上限，防止高宿主ulimit导致启动卡死
if [[ "${WRT_TARGET^^}" == *"ARMSR"* ]]; then
	sed -i 's/ $(if $(CONFIG_aarch64),kmod-thunderx-net)//' ./target/linux/armsr/image/Makefile
	DNSMASQ_INIT="./package/network/services/dnsmasq/files/dnsmasq.init"
	if [ ! -f "$DNSMASQ_INIT" ]; then
		echo "Error: $DNSMASQ_INIT not found for ARMSR nofile patch!" >&2
		exit 1
	fi
	if ! grep -q 'nofile="65535 65535"' "$DNSMASQ_INIT"; then
		sed -i '/procd_open_instance \$cfg/a \\tprocd_set_param limits nofile="65535 65535"' "$DNSMASQ_INIT"
	fi
	if ! grep -q 'nofile="65535 65535"' "$DNSMASQ_INIT"; then
		echo "Error: failed to inject dnsmasq nofile limit for ARMSR!" >&2
		exit 1
	fi
	echo "armsr dnsmasq nofile limit verified!"
fi

#高通平台调整
DTS_PATH="./target/linux/qualcommax/dts/"
if [[ "${WRT_TARGET^^}" == *"QUALCOMMAX"* ]]; then
	#无WIFI配置调整Q6大小
	if [[ "$WRT_WIFI" == "WIFI-NO" ]]; then
		find $DTS_PATH -type f ! -iname '*nowifi*' -exec sed -i 's/ipq\(6018\|8074\).dtsi/ipq\1-nowifi.dtsi/g' {} +
		# target DEFAULT_PACKAGES 会在 make defconfig 时重新拉回 Wi-Fi 包，WIFI-NO 需从 target 源移除
		sed -i -e 's/ wpad-openssl//g' \
			-e 's/ kmod-ath11k-ahb//g' \
			-e 's/ kmod-ath11k-pci//g' \
			-e 's/kmod-ath11k//g' \
			./target/linux/qualcommax/Makefile
		for SUBTARGET in ipq60xx ipq807x; do
			TARGET_MK="./target/linux/qualcommax/$SUBTARGET/target.mk"
			[ -f "$TARGET_MK" ] && sed -i -e 's/ ath11k-firmware-[^ ]*//g' -e 's/ kmod-nss-wifi-drv//g' "$TARGET_MK"
		done
		echo "qualcommax set up nowifi successfully!"
	fi
fi
