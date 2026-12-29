SHELL := /bin/bash

include app.mk

ROOT := $(CURDIR)
REPO := $(abspath $(ROOT)/..)
PREFIX := $(if $(PALM_TOOLCHAIN_PREFIX),$(PALM_TOOLCHAIN_PREFIX),$(abspath $(REPO)/../palm-toolchain/.toolchain/prefix))
DEPS_PREFIX := $(if $(PALM_TLS_DEPS_PREFIX),$(PALM_TLS_DEPS_PREFIX),$(REPO)/.palm-tls/prefix)
SDK := $(PREFIX)/palmdev/sdk/include
WOLFSSL_SETTINGS := $(REPO)/wolfssl/user_settings.h
ENGINE_CONTROL_HEADERS := src/tls_internal.h $(REPO)/wolfssl/palm_cert_cache.h
CC := $(PREFIX)/bin/m68k-none-elf-gcc
ARM_CC ?= clang
ARM_CPU_FLAGS ?= -mcpu=arm7tdmi
ARM_OPT_FLAGS ?= -Os
HOST_CC ?= cc
ARM_TEST_PYTHON ?= python3
OBJCOPY := $(PREFIX)/bin/m68k-none-elf-objcopy
SIZE := $(PREFIX)/bin/m68k-none-elf-size
PILRC := $(PREFIX)/bin/pilrc
BUILD_PRC := $(PREFIX)/bin/build-prc
STUBGEN := $(PREFIX)/bin/m68k-palmos-stubgen
BUILD := $(ROOT)/build
PALM_TLS_TEST_RANDOM ?= 0
ifeq ($(PALM_TLS_TEST_RANDOM),1)
BUILD := $(BUILD)/insecure-test-random
TEST_RANDOM_RESOURCE := $(BUILD)/palm/tRng0001.bin
TEST_RANDOM_FLAGS := -DPALM_TLS_INSECURE_TEST_RANDOM
else ifeq ($(PALM_TLS_TEST_RANDOM),seedless)
BUILD := $(BUILD)/seedless-test
TEST_RANDOM_FLAGS := -DPALM_TLS_INSECURE_TEST_RANDOM
else ifneq ($(PALM_TLS_TEST_RANDOM),0)
$(error PALM_TLS_TEST_RANDOM must be 0, 1, or seedless)
endif
ifeq ($(PALM_TLS_BENCH_P256_KEYSHARE),1)
BUILD := $(BUILD)/p256-keyshare
P256_KEYSHARE_FLAG := -DPALM_TLS_BENCH_P256_KEYSHARE
endif
GENERATED := $(BUILD)/generated
PALM_BUILD := $(BUILD)/palm
PALM_68K_BUILD := $(PALM_BUILD)/68k
PALM_ARM_BUILD := $(PALM_BUILD)/arm
DISPATCH := $(GENERATED)/library-dispatch.s
ELF_11_68K := $(PALM_68K_BUILD)/library-tls11.elf
ELF_12_68K := $(PALM_68K_BUILD)/library.elf
ELF_13_68K := $(PALM_68K_BUILD)/library-tls13.elf
ELF_11_ARM := $(PALM_ARM_BUILD)/library-tls11.elf
ELF_12_ARM := $(PALM_ARM_BUILD)/library.elf
ELF_13_ARM := $(PALM_ARM_BUILD)/library-tls13.elf
ELF_browser_ARM := $(PALM_ARM_BUILD)/library-browser.elf
LIBRARY_CODE := $(PALM_BUILD)/library.bin
BASE_RO := $(PALM_BUILD)/$(LIB_ID)-base.ro
ARM_LIBRARY_CODE := $(PALM_ARM_BUILD)/library.bin
ARM_BASE_RO := $(PALM_ARM_BUILD)/$(LIB_ID)-base.ro
RESOURCE_RCP := $(GENERATED)/library.rcp
ARMLET_OBJECT := $(PALM_BUILD)/armlet.o
ARMLET_CODE := $(PALM_BUILD)/armc0001.bin
P256_COMB := $(GENERATED)/p256_comb.inc
P256_COMB_68K := $(GENERATED)/p256_comb_68k.inc
P256_INVERSE := src/p256_inverse.inc
COMBA_68K := $(PALM_BUILD)/palm_comba_68k.o
P256_FIXED_68K := $(PALM_BUILD)/tls_p256_68k.o
X25519_COMB_68K := $(GENERATED)/x25519_comb.inc
X25519_68K := $(PALM_BUILD)/tls_x25519_68k.o
ARMLET_HOST_TEST := $(BUILD)/host/armlet_math_test
ARMLET_ORACLE := $(BUILD)/host/armlet_oracle.so
COMMON_OBJECTS := $(PALM_BUILD)/tls_verify_profile.o $(PALM_BUILD)/tls_handshake_profile.o \
	$(PALM_BUILD)/dispatch.o
COMMON_OBJECTS_68K := $(PALM_BUILD)/palm_library.o $(PALM_BUILD)/tls_loader.o \
	$(COMMON_OBJECTS) $(PALM_BUILD)/tls_armlet_68k.o
ARM_RESIDENT := $(PALM_ARM_BUILD)/palm_library.o $(PALM_ARM_BUILD)/tls_loader.o
COMMON_OBJECTS_ARM := $(ARM_RESIDENT) $(COMMON_OBJECTS)
LEGACY_RANDOM := $(PALM_BUILD)/tls_palm.o
OBJECTS_12_68K := $(COMMON_OBJECTS_68K) $(LEGACY_RANDOM) $(PALM_BUILD)/tls_engine_12_68k.o $(P256_FIXED_68K) $(COMBA_68K)
OBJECTS_13_68K := $(COMMON_OBJECTS_68K) $(PALM_BUILD)/tls_palm_13.o $(PALM_BUILD)/tls_drbg.o $(PALM_BUILD)/tls_engine_13.o \
	$(P256_FIXED_68K) $(COMBA_68K) $(X25519_68K)
OBJECTS_11_68K := $(COMMON_OBJECTS_68K) $(LEGACY_RANDOM) $(PALM_BUILD)/tls_engine_11.o
OBJECTS_12_ARM := $(COMMON_OBJECTS_ARM) $(PALM_BUILD)/tls_armlet_12.o $(LEGACY_RANDOM) $(PALM_BUILD)/tls_engine_12.o
OBJECTS_13_ARM := $(ARM_RESIDENT) $(COMMON_OBJECTS) $(PALM_BUILD)/tls_armlet_wide.o \
	$(PALM_BUILD)/tls_palm_13_arm.o $(PALM_BUILD)/tls_drbg.o $(PALM_BUILD)/tls_engine_13_arm.o
OBJECTS_11_ARM := $(COMMON_OBJECTS_ARM) $(PALM_BUILD)/tls_armlet.o $(LEGACY_RANDOM) $(PALM_BUILD)/tls_engine_11.o
OBJECTS_browser_ARM := $(ARM_RESIDENT) $(COMMON_OBJECTS) $(PALM_BUILD)/tls_armlet_browser.o $(PALM_BUILD)/tls_palm_browser.o \
	$(PALM_BUILD)/tls_drbg_browser.o $(PALM_BUILD)/tls_engine_browser.o
SDK_INCLUDES := -isystem$(SDK) -isystem$(SDK)/Core -isystem$(SDK)/Core/Hardware \
	-isystem$(SDK)/Core/System -isystem$(SDK)/Core/UI -isystem$(SDK)/Dynamic \
	-isystem$(SDK)/Libraries -isystem$(SDK)/Libraries/PalmOSGlue
ABI_FLAGS := -Wno-multichar -m68000 -mno-align-int -mpcrel -fpic -fshort-enums -mshort
WARN_FLAGS := -Wall -Wextra -Wsign-compare -Wno-unused-parameter -Wno-old-style-declaration -Wno-error=cpp
COMMON_FLAGS := $(ABI_FLAGS) $(WARN_FLAGS) -std=gnu17 -Os -ffunction-sections -fdata-sections \
	-DPALMOS -DPALM_TLS_LIB_BUILD -DWOLFSSL_USER_SETTINGS -Iinclude -Isrc \
	-I$(REPO)/wolfssl -I$(DEPS_PREFIX)/include $(SDK_INCLUDES) $(TEST_RANDOM_FLAGS)
LDFLAGS := $(ABI_FLAGS) -Os -nostartfiles -Wl,--gc-sections \
	-Wl,-T,toolchain/linker.lkr -L$(DEPS_PREFIX)/lib
TLS12_ARCHIVE_68K := -Wl,-l:libwolfssl.a
TLS13_ARCHIVE_68K := -Wl,-l:libwolfssl-tls13.a
TLS11_ARCHIVE_68K := -Wl,-l:libwolfssl-tls11.a
TLS12_ARCHIVE_ARM := -Wl,-l:libwolfssl-armlet.a
TLS13_ARCHIVE_ARM := -Wl,-l:libwolfssl-tls13-armlet.a
TLS11_ARCHIVE_ARM := -Wl,-l:libwolfssl-tls11-armlet.a
TLS12_ARCHIVE_FILE_68K := $(DEPS_PREFIX)/lib/libwolfssl.a
TLS13_ARCHIVE_FILE_68K := $(DEPS_PREFIX)/lib/libwolfssl-tls13.a
TLS11_ARCHIVE_FILE_68K := $(DEPS_PREFIX)/lib/libwolfssl-tls11.a
TLS12_ARCHIVE_FILE_ARM := $(DEPS_PREFIX)/lib/libwolfssl-armlet.a
TLS13_ARCHIVE_FILE_ARM := $(DEPS_PREFIX)/lib/libwolfssl-tls13-armlet.a
TLS11_ARCHIVE_FILE_ARM := $(DEPS_PREFIX)/lib/libwolfssl-tls11-armlet.a
TLS_BROWSER_ARCHIVE_FILE_ARM := $(DEPS_PREFIX)/lib/libwolfssl-browser-armlet.a

TLS_PROFILE ?= full
ifeq ($(TLS_PROFILE),tls13)
PROFILE_SUFFIX := -TLS13
PROFILE_PROTOCOLS := 13
else ifeq ($(TLS_PROFILE),modern)
PROFILE_SUFFIX := -Modern
PROFILE_PROTOCOLS := 12 13
else ifeq ($(TLS_PROFILE),full)
PROFILE_SUFFIX :=
PROFILE_PROTOCOLS := 11 12 13
else ifeq ($(TLS_PROFILE),browser)
PROFILE_SUFFIX := -Browser
PROFILE_PROTOCOLS := browser
else
$(error Unknown TLS_PROFILE '$(TLS_PROFILE)'; choose tls13, modern, full, or browser)
endif

TLS11_RESOURCES_68K := $(addprefix $(PALM_68K_BUILD)/,TlsC0015.bin TlsC0016.bin TlsC0017.bin TlsC0018.bin TlsR0003.bin)
TLS12_RESOURCES_68K := $(addprefix $(PALM_68K_BUILD)/,TlsC0001.bin TlsC0002.bin TlsC0003.bin TlsC0004.bin TlsR0001.bin)
TLS13_RESOURCES_68K := $(addprefix $(PALM_68K_BUILD)/,TlsC000b.bin TlsC000c.bin TlsC000d.bin TlsC000e.bin TlsC000f.bin TlsR0002.bin)
TLS11_RESOURCES_ARM := $(addprefix $(PALM_ARM_BUILD)/,TlsC0015.bin TlsC0016.bin TlsC0017.bin TlsC0018.bin TlsR0003.bin)
TLS12_RESOURCES_ARM := $(addprefix $(PALM_ARM_BUILD)/,TlsC0001.bin TlsC0002.bin TlsC0003.bin TlsC0004.bin TlsR0001.bin)
TLS13_RESOURCES_ARM := $(addprefix $(PALM_ARM_BUILD)/,TlsC000b.bin TlsC000c.bin TlsC000d.bin TlsC000e.bin TlsC000f.bin TlsR0002.bin)
TLSbrowser_RESOURCES_ARM := $(addprefix $(PALM_ARM_BUILD)/,TlsC001f.bin TlsC0020.bin TlsC0021.bin TlsC0022.bin TlsC0023.bin TlsR0004.bin)
PROFILE_RESOURCES_68K := $(foreach protocol,$(PROFILE_PROTOCOLS),$(TLS$(protocol)_RESOURCES_68K))
PROFILE_RESOURCES_ARM := $(foreach protocol,$(PROFILE_PROTOCOLS),$(TLS$(protocol)_RESOURCES_ARM))
PROFILE_ELFS_68K := $(foreach protocol,$(PROFILE_PROTOCOLS),$(ELF_$(protocol)_68K))
PROFILE_ELFS_ARM := $(foreach protocol,$(PROFILE_PROTOCOLS),$(ELF_$(protocol)_ARM))
PRC_68K := $(PALM_BUILD)/$(LIB_ID)68K$(PROFILE_SUFFIX).prc
PRC_ARM := $(PALM_BUILD)/$(LIB_ID)Arm$(PROFILE_SUFFIX).prc
ARMLET_PAD := $(PALM_BUILD)/PadR0001-$(TLS_PROFILE).bin

.PHONY: all test test-arm test-prc profiles profile-tls13 profile-modern profile-full profile-browser clean benchmark benchmark-palm FORCE

all: test

$(GENERATED) $(PALM_BUILD) $(PALM_68K_BUILD) $(PALM_ARM_BUILD):
	@mkdir -p $@

$(DISPATCH): library.def | $(GENERATED)
	$(STUBGEN) -b $(GENERATED)/library library.def

$(RESOURCE_RCP): resources/library.rcp app.mk | $(GENERATED)
	sed 's/@LIB_VERSION@/$(LIB_VERSION)/g' $< > $@

# Both resident dispatchers execute 68K code. Only the OS 5 package may
# call the native relocator before bringing up the selected TLS engine.
$(ARM_RESIDENT): RESIDENT_FLAGS := -DPALM_TLS_ARM_RESIDENT
$(ARM_RESIDENT): | $(PALM_ARM_BUILD)
$(PALM_BUILD)/palm_library.o $(PALM_ARM_BUILD)/palm_library.o: src/palm_library.c \
		include/palm_tls.h $(ENGINE_CONTROL_HEADERS) src/tls_drbg.h src/tls_handshake_profile.h | $(PALM_BUILD)
	$(CC) $(COMMON_FLAGS) $(RESIDENT_FLAGS) -c $< -o $@
$(PALM_BUILD)/tls_loader.o $(PALM_ARM_BUILD)/tls_loader.o: src/tls_loader.c \
		include/palm_tls.h src/tls_segments.h $(ENGINE_CONTROL_HEADERS) src/tls_drbg.h \
		src/tls_handshake_profile.h src/tls_arm_compat.h arm/armlet_abi.h | $(PALM_BUILD)
	$(CC) $(COMMON_FLAGS) $(RESIDENT_FLAGS) -fno-builtin-memset \
		-fno-tree-loop-distribute-patterns -c $< -o $@
# The offline self-test allocates Aes locally. Match the ARM wolfSSL
# archives' alignment settings so both sides agree on its layout.
$(PALM_BUILD)/tls_engine_12.o $(PALM_BUILD)/tls_engine_13_arm.o $(PALM_BUILD)/tls_engine_browser.o: Makefile
$(PALM_BUILD)/tls_engine_12.o $(PALM_BUILD)/tls_armlet_12.o: TLS12_ENGINE_FLAGS := -DPALM_WOLFSSL_TLS12_ONLY -DPALM_WOLFSSL_ENABLE_ARMLET_MATH -DPALM_WOLFSSL_SLOT_CERT_CACHE
$(PALM_BUILD)/tls_engine_12_68k.o: TLS12_ENGINE_FLAGS := -DPALM_WOLFSSL_TLS12_ONLY -DPALM_WOLFSSL_SLOT_CERT_CACHE
$(PALM_BUILD)/tls_engine_12.o $(PALM_BUILD)/tls_engine_12_68k.o: src/tls_engine.c include/palm_tls.h src/tls_palm.h $(ENGINE_CONTROL_HEADERS) src/tls_drbg.h src/tls_handshake_profile.h src/tls_verify_profile.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_TLS_ENGINE_PROTOCOL=12 \
		$(TLS12_ENGINE_FLAGS) -c $< -o $@
$(PALM_BUILD)/tls_engine_13.o: TLS13_ENGINE_FLAGS := -DPALM_WOLFSSL_68K_X25519 $(P256_KEYSHARE_FLAG)
$(PALM_BUILD)/tls_engine_13_arm.o: TLS13_ENGINE_FLAGS := -DPALM_WOLFSSL_ENABLE_ARMLET_MATH -DPALM_WOLFSSL_PARSED_CA_CACHE -DPALM_WOLFSSL_WIDE_CERTS
$(PALM_BUILD)/tls_engine_13.o $(PALM_BUILD)/tls_engine_13_arm.o: src/tls_engine.c include/palm_tls.h src/tls_palm.h $(ENGINE_CONTROL_HEADERS) src/tls_drbg.h src/tls_handshake_profile.h src/tls_verify_profile.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_TLS_ENGINE_PROTOCOL=13 \
		-DWOLFSSL_NO_TLS12 $(TLS13_ENGINE_FLAGS) -c $< -o $@
$(PALM_BUILD)/tls_engine_browser.o: src/tls_engine.c include/palm_tls.h src/tls_palm.h $(ENGINE_CONTROL_HEADERS) src/tls_drbg.h src/tls_handshake_profile.h src/tls_verify_profile.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_TLS_ENGINE_PROTOCOL=13 \
		-DPALM_WOLFSSL_BROWSER -DPALM_WOLFSSL_ENABLE_ARMLET_MATH -c $< -o $@
$(PALM_BUILD)/tls_engine_11.o: src/tls_engine.c include/palm_tls.h src/tls_palm.h $(ENGINE_CONTROL_HEADERS) src/tls_drbg.h src/tls_handshake_profile.h src/tls_verify_profile.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_TLS_ENGINE_PROTOCOL=11 \
		-DPALM_WOLFSSL_TLS11_ONLY -c $< -o $@
$(PALM_BUILD)/tls_palm.o: src/tls_palm.c src/tls_palm.h src/tls_drbg.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -c $< -o $@
$(PALM_BUILD)/tls_palm_13.o: src/tls_palm.c src/tls_palm.h src/tls_drbg.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DWOLFSSL_NO_TLS12 -c $< -o $@
$(PALM_BUILD)/tls_palm_13_arm.o: src/tls_palm.c src/tls_palm.h src/tls_drbg.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DWOLFSSL_NO_TLS12 -DPALM_WOLFSSL_PARSED_CA_CACHE -c $< -o $@
$(PALM_BUILD)/tls_palm_browser.o: src/tls_palm.c src/tls_palm.h src/tls_drbg.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_WOLFSSL_BROWSER -c $< -o $@
$(PALM_BUILD)/tls_drbg.o: src/tls_drbg.c src/tls_drbg.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DWOLFSSL_NO_TLS12 -c $< -o $@
$(PALM_BUILD)/tls_drbg_browser.o: src/tls_drbg.c src/tls_drbg.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_WOLFSSL_BROWSER -c $< -o $@
$(PALM_BUILD)/tRng0001.bin: Makefile | $(PALM_BUILD)
	python3 -c 'import sys; sys.stdout.buffer.write(bytes(range(48)))' > $@
$(PALM_BUILD)/tls_verify_profile.o: src/tls_verify_profile.c src/tls_verify_profile.h include/palm_tls.h | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -c $< -o $@
$(PALM_BUILD)/tls_handshake_profile.o: src/tls_handshake_profile.c src/tls_handshake_profile.h include/palm_tls.h | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -c $< -o $@
# The TLS 1.2 bridge and its wolfSSL archive must agree on fp_int and ecc_point.
$(PALM_BUILD)/tls_armlet.o $(PALM_BUILD)/tls_armlet_12.o: src/tls_armlet.c src/tls_armlet.h src/tls_arm_compat.h src/tls_palm.h src/tls_verify_profile.h arm/armlet_abi.h include/palm_tls.h $(WOLFSSL_SETTINGS) Makefile | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) $(TLS12_ENGINE_FLAGS) -c $< -o $@
$(PALM_BUILD)/tls_armlet_wide.o: src/tls_armlet.c src/tls_armlet.h src/tls_arm_compat.h src/tls_palm.h src/tls_verify_profile.h arm/armlet_abi.h include/palm_tls.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_WOLFSSL_WIDE_CERTS -c $< -o $@
$(PALM_BUILD)/tls_armlet_browser.o: src/tls_armlet.c src/tls_armlet.h src/tls_arm_compat.h src/tls_palm.h src/tls_verify_profile.h arm/armlet_abi.h include/palm_tls.h $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DPALM_WOLFSSL_BROWSER -c $< -o $@
$(PALM_BUILD)/tls_armlet_68k.o: src/tls_armlet_68k.c include/palm_tls.h | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -c $< -o $@
$(COMBA_68K): src/palm_comba_68k.c src/palm_comba_68k.h | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -c $< -o $@
$(P256_FIXED_68K): src/tls_p256_68k.c src/palm_comba_68k.h src/palm_word_chain_68k.h src/tls_handshake_profile.h include/palm_tls.h $(P256_INVERSE) $(P256_COMB_68K) $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -I$(GENERATED) -c $< -o $@
$(X25519_COMB_68K): tools/generate-x25519-comb.mjs | $(GENERATED)
	node $< $@
$(X25519_68K): src/tls_x25519_68k.c src/tls_x25519_68k.h src/palm_comba_68k.h src/palm_word_chain_68k.h src/tls_handshake_profile.h $(X25519_COMB_68K) $(WOLFSSL_SETTINGS) | $(PALM_BUILD)
	$(CC) $(filter-out -mpcrel -fpic,$(COMMON_FLAGS)) -DWOLFSSL_NO_TLS12 \
		-DPALM_WOLFSSL_68K_X25519 -I$(GENERATED) -c $< -o $@
$(PALM_BUILD)/dispatch.o: $(DISPATCH) | $(PALM_BUILD)
	$(CC) $(ABI_FLAGS) -c $< -o $@

$(ELF_12_68K): $(OBJECTS_12_68K) toolchain/linker.lkr $(TLS12_ARCHIVE_FILE_68K) | $(PALM_68K_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_68K_BUILD)/$(LIB_ID)-tls12.map \
		-Wl,--emit-relocs $(OBJECTS_12_68K) $(TLS12_ARCHIVE_68K)
$(ELF_11_68K): $(OBJECTS_11_68K) toolchain/linker.lkr $(TLS11_ARCHIVE_FILE_68K) | $(PALM_68K_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_68K_BUILD)/$(LIB_ID)-tls11.map \
		-Wl,--emit-relocs $(OBJECTS_11_68K) $(TLS11_ARCHIVE_68K)
$(ELF_13_68K): $(OBJECTS_13_68K) toolchain/linker.lkr $(TLS13_ARCHIVE_FILE_68K) | $(PALM_68K_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_68K_BUILD)/$(LIB_ID)-tls13.map \
		-Wl,--emit-relocs $(OBJECTS_13_68K) $(TLS13_ARCHIVE_68K)

$(ELF_12_ARM): $(OBJECTS_12_ARM) toolchain/linker.lkr $(TLS12_ARCHIVE_FILE_ARM) | $(PALM_ARM_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_ARM_BUILD)/$(LIB_ID)-tls12.map \
		-Wl,--emit-relocs $(OBJECTS_12_ARM) $(TLS12_ARCHIVE_ARM)
$(ELF_11_ARM): $(OBJECTS_11_ARM) toolchain/linker.lkr $(TLS11_ARCHIVE_FILE_ARM) | $(PALM_ARM_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_ARM_BUILD)/$(LIB_ID)-tls11.map \
		-Wl,--emit-relocs $(OBJECTS_11_ARM) $(TLS11_ARCHIVE_ARM)
$(ELF_13_ARM): $(OBJECTS_13_ARM) toolchain/linker.lkr $(TLS13_ARCHIVE_FILE_ARM) | $(PALM_ARM_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_ARM_BUILD)/$(LIB_ID)-tls13.map \
		-Wl,--emit-relocs $(OBJECTS_13_ARM) $(TLS13_ARCHIVE_ARM)
$(ELF_browser_ARM): $(OBJECTS_browser_ARM) toolchain/linker.lkr $(TLS_BROWSER_ARCHIVE_FILE_ARM) | $(PALM_ARM_BUILD)
	$(CC) -o $@ $(LDFLAGS) -Wl,-Map,$(PALM_ARM_BUILD)/$(LIB_ID)-browser.map \
		-Wl,--emit-relocs $(OBJECTS_browser_ARM) -Wl,-l:libwolfssl-browser-armlet.a

$(LIBRARY_CODE): $(firstword $(PROFILE_ELFS_68K))
$(ARM_LIBRARY_CODE): $(firstword $(PROFILE_ELFS_ARM))
$(LIBRARY_CODE) $(ARM_LIBRARY_CODE):
	$(OBJCOPY) -O binary $< $@ -j .text
	@test "$$(wc -c < $@)" -lt 65000

define ENGINE_RESOURCES
$(2)/TlsC$(3).bin: $(1) | $(2)
	$$(OBJCOPY) -O binary $$< $$@ -j .tls2
$(2)/TlsC$(4).bin: $(1) | $(2)
	$$(OBJCOPY) -O binary $$< $$@ -j .tls3
$(2)/TlsC$(5).bin: $(1) | $(2)
	$$(OBJCOPY) -O binary $$< $$@ -j .tls4a
$(2)/TlsC$(6).bin: $(1) | $(2)
	$$(OBJCOPY) -O binary $$< $$@ -j .tls5
$(2)/TlsR$(7).bin: $(1) $$(REPO)/tools/generate-tls-segments.mjs | $(2)
	node $$(REPO)/tools/generate-tls-segments.mjs $$< $$@ $$(PREFIX)/bin/m68k-none-elf-readelf
endef

$(eval $(call ENGINE_RESOURCES,$(ELF_12_68K),$(PALM_68K_BUILD),0001,0002,0003,0004,0001))
$(eval $(call ENGINE_RESOURCES,$(ELF_13_68K),$(PALM_68K_BUILD),000b,000c,000d,000e,0002))
$(eval $(call ENGINE_RESOURCES,$(ELF_11_68K),$(PALM_68K_BUILD),0015,0016,0017,0018,0003))
$(eval $(call ENGINE_RESOURCES,$(ELF_12_ARM),$(PALM_ARM_BUILD),0001,0002,0003,0004,0001))
$(eval $(call ENGINE_RESOURCES,$(ELF_13_ARM),$(PALM_ARM_BUILD),000b,000c,000d,000e,0002))
$(eval $(call ENGINE_RESOURCES,$(ELF_11_ARM),$(PALM_ARM_BUILD),0015,0016,0017,0018,0003))
$(eval $(call ENGINE_RESOURCES,$(ELF_browser_ARM),$(PALM_ARM_BUILD),001f,0020,0021,0022,0004))

$(PALM_68K_BUILD)/TlsC000f.bin: $(ELF_13_68K)
	$(OBJCOPY) -O binary $< $@ -j .tls6
$(PALM_ARM_BUILD)/TlsC000f.bin: $(ELF_13_ARM)
	$(OBJCOPY) -O binary $< $@ -j .tls6
$(PALM_ARM_BUILD)/TlsC0023.bin: $(ELF_browser_ARM)
	$(OBJCOPY) -O binary $< $@ -j .tls6

$(P256_COMB): tools/generate-p256-comb.mjs | $(GENERATED)
	node $< $@
$(P256_COMB_68K): tools/generate-p256-comb.mjs | $(GENERATED)
	node $< $@ m68k

$(PALM_BUILD)/armlet-config: FORCE | $(PALM_BUILD)
	@printf '%s\n' '$(ARM_CC) --target=armv4t-none-eabi $(ARM_CPU_FLAGS) -march=armv4t -marm $(ARM_OPT_FLAGS)' > $@.tmp
	@cmp -s $@.tmp $@ && rm $@.tmp || mv $@.tmp $@

$(ARMLET_OBJECT): arm/multiply.c arm/armlet_abi.h arm/ed25519_field.inc arm/sha512_arm.inc $(P256_INVERSE) $(P256_COMB) $(PALM_BUILD)/armlet-config Makefile | $(PALM_BUILD)
	$(ARM_CC) --target=armv4t-none-eabi $(ARM_CPU_FLAGS) -march=armv4t -marm $(ARM_OPT_FLAGS) \
		-ffreestanding -fno-builtin -fno-stack-protector -fomit-frame-pointer \
		-fpic -ffunction-sections -fdata-sections -I$(GENERATED) \
		-Wall -Wextra -Werror -c $< -o $@
$(ARMLET_CODE): $(ARMLET_OBJECT) tools/extract-armlet.mjs tools/arm-attributes.mjs
	node tools/extract-armlet.mjs $< $@
$(ARMLET_PAD): $(PROFILE_RESOURCES_ARM) $(TEST_RANDOM_RESOURCE) tools/generate-armlet-pad.mjs Makefile | $(PALM_BUILD)
	node tools/generate-armlet-pad.mjs $@ $(PROFILE_RESOURCES_ARM) $(TEST_RANDOM_RESOURCE)
$(ARMLET_HOST_TEST): tests/armlet_math_test.c arm/multiply.c arm/armlet_abi.h arm/ed25519_field.inc src/tls_arm_compat.h $(P256_INVERSE) $(P256_COMB)
	@mkdir -p $(dir $@)
	$(HOST_CC) -std=c99 -O2 -Wall -Wextra -Werror \
		-DPALM_ARMLET_HOST_TEST -I$(GENERATED) $(filter %.c,$^) -o $@
$(ARMLET_ORACLE): arm/multiply.c arm/armlet_abi.h arm/ed25519_field.inc $(P256_INVERSE) $(P256_COMB)
	@mkdir -p $(dir $@)
	$(HOST_CC) -std=c99 -O2 -shared -fPIC -Wall -Wextra -Werror \
		-DPALM_ARMLET_HOST_TEST -I$(GENERATED) $< -o $@

$(BASE_RO): $(LIBRARY_CODE)
$(ARM_BASE_RO): $(ARM_LIBRARY_CODE)
$(BASE_RO) $(ARM_BASE_RO): $(RESOURCE_RCP)
	cd $(@D) && $(PILRC) -ro -o $@ -creator $(LIB_CREATOR) \
		-type $(LIB_TYPE) -name '$(LIB_NAME)' $(RESOURCE_RCP)

$(PRC_68K): $(LIBRARY_CODE) $(PROFILE_RESOURCES_68K) resources/library.rcp app.mk $(BASE_RO) $(TEST_RANDOM_RESOURCE)
	$(BUILD_PRC) --no-check -o $@ -n '$(LIB_NAME)' -c $(LIB_CREATOR) \
		-t $(LIB_TYPE) -v $(LIB_DB_VERSION) \
		$(BASE_RO) $(PROFILE_RESOURCES_68K) $(TEST_RANDOM_RESOURCE)
	@echo "Built $@"

$(PRC_ARM): $(ARM_LIBRARY_CODE) $(PROFILE_RESOURCES_ARM) resources/library.rcp app.mk \
		$(ARM_BASE_RO) $(ARMLET_CODE) $(ARMLET_PAD) $(TEST_RANDOM_RESOURCE)
	$(BUILD_PRC) --no-check -o $@ -n '$(LIB_NAME)' -c $(LIB_CREATOR) \
		-t $(LIB_TYPE) -v $(LIB_DB_VERSION) \
		$(ARM_BASE_RO) $(PROFILE_RESOURCES_ARM) $(TEST_RANDOM_RESOURCE) $(ARMLET_PAD) $(ARMLET_CODE)
	@echo "Built $@"

ifeq ($(TLS_PROFILE),browser)
test-prc: $(PRC_ARM)
else
test-prc: $(PRC_68K) $(PRC_ARM)
	node tools/validate_library.mjs $(PRC_68K) 68k $(TLS_PROFILE) $(LIB_VERSION) $(LIB_DB_VERSION) $(if $(TEST_RANDOM_RESOURCE),test-seed,no-test-seed)
endif
	node tools/validate_library.mjs $(PRC_ARM) arm $(TLS_PROFILE) $(LIB_VERSION) $(LIB_DB_VERSION) $(if $(TEST_RANDOM_RESOURCE),test-seed,no-test-seed)
	$(SIZE) $(PROFILE_ELFS_68K) $(PROFILE_ELFS_ARM)

test: profiles $(ARMLET_HOST_TEST) $(ARMLET_ORACLE)
	$(ARMLET_HOST_TEST)
	python3 tests/arm_build_test.py --cc '$(ARM_CC)'
	python3 tests/crypto_oracle_test.py --host-library $(ARMLET_ORACLE)
	python3 tests/hex_import_test.py --source $(DEPS_PREFIX)/../src/wolfssl
	python3 tests/binary_import_test.py --source $(DEPS_PREFIX)/../src/wolfssl
	python3 tests/binary_export_test.py --source $(DEPS_PREFIX)/../src/wolfssl
	python3 tests/verify_profile_test.py
	python3 tests/handshake_profile_test.py
	python3 tests/handshake_receive_test.py
	python3 tests/cert_signature_cache_test.py
	python3 tests/peer_lookup_test.py
	python3 tests/session_id_test.py
	python3 tests/resident_protocol_test.py
	python3 tests/p256_validation_bridge_test.py
	python3 tests/aes_gcm_cache_bridge_test.py
	python3 tests/hkdf_bridge_test.py
	python3 tests/cert_hash_bridge_test.py
	python3 tests/rsa_public_bridge_test.py
	python3 tests/trust_snapshot_test.py
	python3 tests/public_ca_pem_test.py
	python3 tests/utc_clock_test.py
	python3 tests/asn_length_test.py
	python3 tests/loader_relocation_test.py

# Optional CPU instruction emulation requires tests/requirements-arm.txt.
# The same extracted image must execute on TI925T, PXA255 and PXA270.
test-arm: $(ARMLET_CODE)
	$(ARM_TEST_PYTHON) tests/crypto_oracle_test.py --arm-image $(ARMLET_CODE) --cpu ti925t
	$(ARM_TEST_PYTHON) tests/crypto_oracle_test.py --arm-image $(ARMLET_CODE) --cpu pxa255
	$(ARM_TEST_PYTHON) tests/crypto_oracle_test.py --arm-image $(ARMLET_CODE) --cpu pxa270

benchmark:
	$(MAKE) -C bench check

benchmark-palm:
	$(MAKE) -C bench palm

profiles:
	$(MAKE) TLS_PROFILE=tls13 test-prc
	$(MAKE) TLS_PROFILE=modern test-prc
	$(MAKE) TLS_PROFILE=browser test-prc
	$(MAKE) TLS_PROFILE=full test-prc

profile-tls13 profile-modern profile-full profile-browser:
	$(MAKE) TLS_PROFILE=$(patsubst profile-%,%,$@) test-prc

clean:
	rm -rf build
