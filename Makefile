TARGET = iphone:clang:16.5:15.0
ARCHS = arm64 arm64e
INSTALL_TARGET_PROCESSES = bluetoothd

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = AirPodsMismatchCaseBattery
AirPodsMismatchCaseBattery_FILES = $(filter-out Source/Debug.x Source/Debug.m,$(wildcard Source/*.x Source/*.m))
AirPodsMismatchCaseBattery_CFLAGS = -fobjc-arc

ifeq ($(ACB_DEBUG),1)
AirPodsMismatchCaseBattery_FILES += Source/Debug.m Source/Debug.x
AirPodsMismatchCaseBattery_CFLAGS += -DACB_DEBUG
endif

include $(THEOS)/makefiles/tweak.mk
