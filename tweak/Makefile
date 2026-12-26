# SPDX-License-Identifier: GPL-3.0-only
TARGET = iphone:clang:5.1:2.0
ARCHS = armv6 armv7

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = hacktivated
hacktivated_FILES = selfpatch.c ../macho.c ../arm.c ../legacy.c ../six.c ../native.c ../mad.c
hacktivated_CFLAGS = -I.. -std=c99 -Wno-error -fno-builtin -D_FORTIFY_SOURCE=0
hacktivated_CFLAGS += -fno-objc-arc
hacktivated_LDFLAGS = -Wl,-dead_strip_dylibs

include $(THEOS_MAKE_PATH)/tweak.mk
