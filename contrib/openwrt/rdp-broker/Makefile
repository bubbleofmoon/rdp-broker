# Build with scripts/build_openwrt.sh and an official x86_64 OpenWrt SDK.
include $(TOPDIR)/rules.mk

PKG_NAME:=rdp-broker
BROKER_VERSION?=0.7.1
PKG_VERSION:=$(BROKER_VERSION)
BROKER_RELEASE?=1
PKG_RELEASE:=$(BROKER_RELEASE)
PKG_LICENSE:=MIT
PKG_BUILD_DIR:=$(BUILD_DIR)/$(PKG_NAME)-$(PKG_VERSION)
PKGARCH:=$(ARCH_PACKAGES)
PKG_FLAGS:=nonshared
PKG_BUILD_FLAGS:=no-mips16

include $(INCLUDE_DIR)/package.mk

define Package/rdp-broker-core
  SECTION:=net
  CATEGORY:=Network
  TITLE:=RDP Broker router client
  DEPENDS:=@TARGET_x86_64
  USERID:=rdpbroker:rdpbroker
endef

define Package/luci-app-rdp-broker
  SECTION:=luci
  CATEGORY:=LuCI
  SUBMENU:=3. Applications
  TITLE:=RDP Broker client settings
  PKGARCH:=all
  DEPENDS:=+rdp-broker-core +luci-base +rpcd
endef

define Build/Prepare
	$(INSTALL_DIR) $(PKG_BUILD_DIR)
	$(INSTALL_BIN) ./files/rdp-broker-core $(PKG_BUILD_DIR)/rdp-broker-core
endef

define Build/Compile
endef

define Package/rdp-broker-core/install
	$(INSTALL_DIR) $(1)/usr/bin $(1)/etc/init.d
	$(INSTALL_BIN) $(PKG_BUILD_DIR)/rdp-broker-core $(1)/usr/bin/
	$(INSTALL_BIN) ./files/rdp-broker.init $(1)/etc/init.d/rdp-broker
endef

# The two native package managers run different hooks during replacement.
ifeq ($(CONFIG_USE_APK),y)
define Package/rdp-broker-core/preinst
#!/bin/sh
if [ -z "$$IPKG_INSTROOT" ] && [ "$$PKG_UPGRADE" = "1" ] && [ -x /usr/bin/rdp-broker-core ]; then
	/usr/bin/rdp-broker-core before-upgrade || exit 1
fi
endef
else
# Kwrt skips the normal start hook for disabled units on upgrade. Consume
# the outgoing client's protected handoff without changing boot preference.
# Stock OpenWrt and enabled Kwrt units already receive this call.
define Package/rdp-broker-core/postinst
#!/bin/sh
if [ -z "$$IPKG_INSTROOT" ] && [ "$$PKG_UPGRADE" = "1" ] && [ -s /etc/openwrt_release ]; then
	. /etc/openwrt_release
	if [ "$$DISTRIB_ID:$$DISTRIB_RELEASE" = "Kwrt:25.12-SNAPSHOT" ] && ! /etc/init.d/rdp-broker enabled; then
		PKG_UPGRADE=1 /etc/init.d/rdp-broker start || exit 1
	fi
fi
endef
endif

define Package/rdp-broker-core/prerm
#!/bin/sh
if [ -z "$$IPKG_INSTROOT" ] && [ -x /usr/bin/rdp-broker-core ]; then
	if [ "$$PKG_UPGRADE" = "1" ]; then
		/usr/bin/rdp-broker-core before-upgrade || exit 1
	else
		/usr/bin/rdp-broker-core before-remove || exit 1
	fi
fi
endef

define Package/luci-app-rdp-broker/install
	$(INSTALL_DIR) $(1)/www/luci-static/resources/view $(1)/usr/share/luci/menu.d
	$(INSTALL_DIR) $(1)/usr/libexec/rpcd $(1)/usr/share/rpcd/acl.d
	$(INSTALL_DATA) ./files/luci/rdp-broker.js $(1)/www/luci-static/resources/view/
	$(INSTALL_DATA) ./files/luci/menu.json $(1)/usr/share/luci/menu.d/luci-app-rdp-broker.json
	$(INSTALL_DATA) ./files/luci/acl.json $(1)/usr/share/rpcd/acl.d/luci-app-rdp-broker.json
	$(INSTALL_BIN) ./files/luci/rpcd $(1)/usr/libexec/rpcd/rdp-broker
endef

define Package/luci-app-rdp-broker/postinst
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] || /etc/init.d/rpcd reload
endef

define Package/luci-app-rdp-broker/postrm
#!/bin/sh
[ -n "$$IPKG_INSTROOT" ] || /etc/init.d/rpcd reload
endef

$(eval $(call BuildPackage,rdp-broker-core))
$(eval $(call BuildPackage,luci-app-rdp-broker))

# Sign each standalone APK during mkpkg as well as the repository index.
# The private build identity always stays in the SDK.
ifeq ($(CONFIG_USE_APK)$(CONFIG_SIGNED_PACKAGES),yy)
  APK_SCRIPTS_rdp-broker-core += --sign-key $(BUILD_KEY_APK_SEC)
  APK_SCRIPTS_luci-app-rdp-broker += --sign-key $(BUILD_KEY_APK_SEC)
endif
