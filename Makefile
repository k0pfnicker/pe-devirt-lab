CC := gcc
MINGW_CC := x86_64-w64-mingw32-gcc

STD := -std=c11
WARN := -Wall -Wextra -Werror
LDLIBS := -lm

VMP_DIR ?= $(HOME)/Downloads/VMProtectDemo
VMP_INC := $(VMP_DIR)/Include/C
VMP_LINUX_LIB := $(VMP_DIR)/Lib/Linux
VMP_WIN_MINGW_LIB := $(VMP_DIR)/Lib/Windows/MinGW
VMP_FN ?= 7
VMP_STYLE ?= explicit

ifeq ($(VMP_STYLE),explicit)
VMP_STYLE_NUM := 0
else ifeq ($(VMP_STYLE),generic)
VMP_STYLE_NUM := 1
else ifeq ($(VMP_STYLE),function)
VMP_STYLE_NUM := 2
else
$(error Ungueltiger VMP_STYLE='$(VMP_STYLE)' (erlaubt: explicit | generic | function))
endif
VMP_STYLE_FLAG := -DVMP_MARKER_STYLE=$(VMP_STYLE_NUM)

DLL_LDFLAGS := -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000

SRC := sys_ops.c
HDRS := sys_ops.h vmp_markers.h

SO_BASE := libvmp_c_demo.so
SO_SDK := libvmp_c_demo_sdk.so
SO_SDK_ALL := libvmp_c_demo_sdk_all.so

DLL_BASE := vmp_c_demo.dll
DLL_SDK := vmp_c_demo_sdk.dll
DLL_SDK_ALL := vmp_c_demo_sdk_all.dll

.PHONY: all all-libs so so-sdk so-sdk-all dll dll-sdk dll-sdk-all test clean distclean

# Standard-Target: baut die Linux Shared Library (.so)
all: so

# Baut alle Linux-.so- und Windows-.dll-Varianten
all-libs: so so-sdk so-sdk-all dll dll-sdk dll-sdk-all

so: $(SRC) $(HDRS)
	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
		-o $(SO_BASE) $(SRC) $(LDLIBS)

so-sdk: $(SRC) $(HDRS)
	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
		-o $(SO_SDK) $(SRC) \
		-L"$(VMP_LINUX_LIB)" -Wl,-rpath,"$(VMP_LINUX_LIB)" -lVMProtectSDK64 $(LDLIBS)

so-sdk-all: $(SRC) $(HDRS)
	$(CC) $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer -fPIC -shared -fvisibility=hidden \
		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
		-o $(SO_SDK_ALL) $(SRC) \
		-L"$(VMP_LINUX_LIB)" -Wl,-rpath,"$(VMP_LINUX_LIB)" -lVMProtectSDK64 $(LDLIBS)

# Windows x64 DLL (Cross-Compile mit mingw-w64, Standard-ImageBase 0x180000000)
dll: $(SRC) $(HDRS)
	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
		-o $(DLL_BASE) $(SRC) -ladvapi32 $(LDLIBS)

dll-sdk: $(SRC) $(HDRS)
	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
		-DUSE_VMP_SDK -DVMP_TARGET_FN=$(VMP_FN) $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
		-o $(DLL_SDK) $(SRC) "$(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a" -ladvapi32 $(LDLIBS)

dll-sdk-all: $(SRC) $(HDRS)
	$(MINGW_CC) $(STD) $(WARN) -Wno-unknown-pragmas -O1 -g -fno-omit-frame-pointer $(DLL_LDFLAGS) \
		-DUSE_VMP_SDK -DVMP_TARGET_FN=0 $(VMP_STYLE_FLAG) -I"$(VMP_INC)" \
		-o $(DLL_SDK_ALL) $(SRC) "$(VMP_WIN_MINGW_LIB)/VMProtectSDK64.a" -ladvapi32 $(LDLIBS)

test: so so-sdk so-sdk-all
	python3 test_so.py

clean:
	rm -f $(SO_BASE) $(SO_SDK) $(SO_SDK_ALL) $(DLL_BASE) $(DLL_SDK) $(DLL_SDK_ALL)

distclean: clean
	rm -rf dist dist_win
