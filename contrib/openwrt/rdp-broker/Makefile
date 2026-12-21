# Build with scripts/build_openwrt.sh and an official x86_64 OpenWrt SDK.
include $(TOPDIR)/rules.mk

PKG_NAME:=rdp-broker
PKG_VERSION:=0.1.0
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

$(eval $(call BuildPackage,rdp-broker-core))

# Sign each standalone APK during mkpkg as well as the repository index.
# The private build identity always stays in the SDK.
ifeq ($(CONFIG_USE_APK)$(CONFIG_SIGNED_PACKAGES),yy)
  APK_SCRIPTS_rdp-broker-core += --sign-key $(BUILD_KEY_APK_SEC)
endif
