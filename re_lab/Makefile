CC       := gcc
MINGW_CC := x86_64-w64-mingw32-gcc

STD    := -std=c11
WARN   := -Wall -Wextra -Werror
CFLAGS := $(STD) $(WARN) -O1 -g -fno-omit-frame-pointer

DLL_LDFLAGS := -shared -static-libgcc -Wl,--disable-auto-image-base -Wl,--image-base,0x180000000

DLL_OUT   := toy_stack_vm.dll
TRACE_BIN := toy_vm_trace
TRACE_DIR := traces

.PHONY: all dll tracer traces clean

all: dll tracer traces

dll: toy_stack_vm.c toy_stack_vm.h
	$(MINGW_CC) $(CFLAGS) $(DLL_LDFLAGS) -o $(DLL_OUT) toy_stack_vm.c

tracer: toy_vm_trace.c toy_stack_vm.c toy_stack_vm.h
	$(CC) $(CFLAGS) -o $(TRACE_BIN) toy_vm_trace.c toy_stack_vm.c

traces: tracer
	mkdir -p $(TRACE_DIR)
	./$(TRACE_BIN) $(TRACE_DIR)

clean:
	rm -f $(DLL_OUT) $(TRACE_BIN)
	rm -rf $(TRACE_DIR)
