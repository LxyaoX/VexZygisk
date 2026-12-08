ROOT_DIR ?= .
BUILD_TYPE ?= debug
API_LEVEL ?= 25
ARCH ?= arm64-v8a

VER_NAME ?= v2.5.0
# VER_CODE = commit count + 51: 17 commits were squashed away on 2026-09-02,
# the last pre-squash build was 591, so the sequence continues from there.
GIT_COUNT ?= $(shell git -C "$(ROOT_DIR)" rev-list HEAD --count 2>/dev/null || echo 540)
VER_CODE ?= $(shell expr $(GIT_COUNT) + 51)
COMMIT_HASH ?= $(shell git -C "$(ROOT_DIR)" rev-parse --verify --short HEAD 2>/dev/null || echo unknown)

MIN_KSU_VERSION ?= 10940
MIN_KSUD_VERSION ?= 11425
MIN_APATCH_VERSION ?= 10762

# INFO: Which root solution the binaries are built for: ksu (default) or
#       apatch. The two flavours ship as separate archives.
ROOT_IMPL ?= ksu

ifeq ($(ROOT_IMPL),apatch)
	ROOT_IMPL_DEF = -DROOT_IMPL_APATCH
else
	ROOT_IMPL = ksu
	ROOT_IMPL_DEF =
endif

MODULE_ID ?= rezygisk
MODULE_NAME ?= VexZygisk

NDK_VERSION ?= 29.0.13113456
ANDROID_HOME ?= $(HOME)/Android/Sdk
NDK_PATH ?= $(ANDROID_HOME)/ndk/$(NDK_VERSION)
TOOLCHAIN = $(NDK_PATH)/toolchains/llvm/prebuilt/linux-x86_64

ifeq ($(TERMUX_VERSION),)
	CC = $(TOOLCHAIN)/bin/clang
	CXX = $(TOOLCHAIN)/bin/clang++
	AR = $(TOOLCHAIN)/bin/llvm-ar
	STRIP = $(TOOLCHAIN)/bin/llvm-strip
	SYSROOT = $(TOOLCHAIN)/sysroot
else
	CC = clang
	CXX = clang++
	AR = llvm-ar
	STRIP = llvm-strip
endif

BUILD_DIR ?= $(ROOT_DIR)/build

TARGET_arm64-v8a = aarch64-linux-android$(API_LEVEL)

ifneq ($(SYSROOT),)
	CC_ARCH = $(CC) --target=$(TARGET_$(ARCH)) --sysroot=$(SYSROOT)
	CXX_ARCH = $(CXX) --target=$(TARGET_$(ARCH)) --sysroot=$(SYSROOT)
else
	CC_ARCH = $(CC) --target=$(TARGET_$(ARCH))
	CXX_ARCH = $(CXX) --target=$(TARGET_$(ARCH))
endif

NDK_CFLAGS = -DANDROID -fdata-sections -ffunction-sections -funwind-tables \
	-fstack-protector-strong -no-canonical-prefixes -D_FORTIFY_SOURCE=2 \
	-Wformat -Werror=format-security
