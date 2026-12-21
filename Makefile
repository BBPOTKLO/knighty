# Knighty — rootless JB hide tweak for Dopamine iOS 18+
# Build: make package THEOS_PACKAGE_SCHEME=rootless
# Install: copy .deb to device, dpkg -i

TARGET := iphone:clang:latest:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = SpringBoard

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = Knighty

Knighty_FILES = src/Tweak.x src/Rules.m src/FSHooks.m src/DyldHooks.m src/VmHooks.m src/NetHooks.m src/SyscallHooks.m src/HookUtil.m src/Prefs.m
Knighty_CFLAGS = -fobjc-arc -Wno-unused-function
Knighty_FRAMEWORKS = UIKit Foundation Network CFNetwork SystemConfiguration

include $(THEOS_MAKE_PATH)/tweak.mk

internal-stage::
	$(ECHO_NOTHING)mkdir -p $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences$(ECHO_END)
	$(ECHO_NOTHING)cp prefs/entry.plist $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/KnightyPrefs.plist$(ECHO_END)
	$(ECHO_NOTHING)cp prefs/apps.plist $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/KnightyApps.plist$(ECHO_END)
	$(ECHO_NOTHING)cp prefs/Resources/icon.png $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/icon.png$(ECHO_END)
	$(ECHO_NOTHING)cp prefs/Resources/icon@2x.png $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/icon@2x.png$(ECHO_END)
	$(ECHO_NOTHING)cp prefs/Resources/icon@3x.png $(THEOS_STAGING_DIR)/Library/PreferenceLoader/Preferences/icon@3x.png$(ECHO_END)

ifeq ($(THEOS_PACKAGE_SCHEME),rootless)
internal-package::
	@echo "[Knighty] Built rootless package for Dopamine /var/jb"
endif
