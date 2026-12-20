/* Harmless 32-bit x86 FS:[0x00] SEH chain & `call $+5; pop` PIC demo (Wave 34 / Report #100).
 *
 * Demonstrates two classic 32-bit-only Windows x86 mechanisms (contrasting with
 * x64's RIP-relative addressing and static .pdata/.xdata unwind tables):
 *   1. x86_pic_lookup(idx, x)        : `call $+5; pop reg` delta-PIC table read
 *                                      with ZERO HIGHLOW relocations in function.
 *   2. x86_seh_guarded(mode, a, b)   : links `{Next, Handler, SafeEip, SafeEsp,
 *                                      SafeEbp}` into `FS:[0x00]`, triggers
 *                                      mode=0 normal / mode=1 AV (0xC0000005) /
 *                                      mode=2 Div0 (0xC0000094), recovers via
 *                                      __cdecl SEH handler updating 32-bit
 *                                      CONTEXT, and restores `FS:[0x00]` to
 *                                      `0xFFFFFFFF` before returning.
 *   3. x86_seh_unhandled(a)          : faults with `FS:[0x00] == 0xFFFFFFFF`
 *                                      (end-of-chain sentinel -> unhandled).
 *
 * Zero anti-debug, zero evasion, zero offensive APIs.
 */

#include <stdint.h>

#define SEH32_EXPORT __declspec(dllexport)
#define SEH32_NOINLINE __attribute__((noinline))

/* Minimal 32-bit Windows EXCEPTION_RECORD (winnt.h i386 layout) */
typedef struct {
    uint32_t ExceptionCode;
    uint32_t ExceptionFlags;
    uint32_t ExceptionRecord;
    uint32_t ExceptionAddress;
    uint32_t NumberParameters;
    uint32_t ExceptionInformation[15];
} ExceptionRecord32;

/* Extended 32-bit stack EXCEPTION_REGISTRATION_RECORD at FS:[0x00] */
typedef struct {
    uint32_t Next;
    uint32_t Handler;
    uint32_t SafeEip;
    uint32_t SafeEsp;
    uint32_t SafeEbp;
} ExcRegFrame32;

/* Standard 32-bit Windows i386 CONTEXT layout (size 0x2CC, GPR offsets 0x9C..0xC8) */
typedef struct {
    uint8_t  _pad0[0x9C];
    uint32_t Edi;     /* +0x9C */
    uint32_t Esi;     /* +0xA0 */
    uint32_t Ebx;     /* +0xA4 */
    uint32_t Edx;     /* +0xA8 */
    uint32_t Ecx;     /* +0xAC */
    uint32_t Eax;     /* +0xB0 */
    uint32_t Ebp;     /* +0xB4 */
    uint32_t Eip;     /* +0xB8 */
    uint32_t SegCs;   /* +0xBC */
    uint32_t EFlags;  /* +0xC0 */
    uint32_t Esp;     /* +0xC4 */
    uint32_t SegSs;   /* +0xC8 */
} Context32;

static uint32_t rotl32(uint32_t x, uint32_t r) {
    r &= 31u;
    return (x << r) | (x >> ((32u - r) & 31u));
}

/* 1. True `call $+5; pop` position-independent lookup (0 HIGHLOW relocs) */
SEH32_EXPORT uint32_t __cdecl x86_pic_lookup(uint32_t idx, uint32_t x) {
    uint32_t entry = 0u;
    uint32_t slot = idx & 3u;
    __asm__ volatile (
        "call 1f\n\t"
        "1:\n\t"
        "pop %%ecx\n\t"
        "jmp 3f\n\t"
        ".p2align 2\n\t"
        "2:\n\t"
        ".long 0x13579bdf, 0x2468ace0, 0x9e3779b9, 0x517cc1b7\n\t"
        "3:\n\t"
        "movl (2b - 1b)(%%ecx, %1, 4), %0\n\t"
        : "=r"(entry)
        : "r"(slot)
        : "ecx", "cc"
    );
    return (entry ^ x) + rotl32(x, 7u);
}

/* Inner worker called under SEH protection (or unprotected in negative probe) */
SEH32_NOINLINE uint32_t __cdecl seh_inner_worker(uint32_t mode, uint32_t a, uint32_t b) {
    if (mode == 0u) {
        return ((a + b * 5u) ^ 0x13572468u);
    }
    if (mode == 1u) {
        /* Intentional NULL read on unmapped Null-Page -> 0xC0000005 */
        volatile uint32_t *null_ptr = (volatile uint32_t *)0;
        return *null_ptr + a;
    }
    if (mode == 2u) {
        /* Intentional hardware unsigned divide-by-zero (#DE) -> 0xC0000094 */
        uint32_t q = 0u;
        __asm__ volatile (
            "xorl %%edx, %%edx\n\t"
            "xorl %%ecx, %%ecx\n\t"
            "divl %%ecx\n\t"
            : "=a"(q)
            : "a"(a + 1u)
            : "ecx", "edx", "cc"
        );
        return q;
    }
    return 0u;
}

/* 32-bit __cdecl SEH exception handler invoked by dispatcher via FS:[0] chain */
uint32_t __cdecl x86_seh_handler(
    ExceptionRecord32 *exc_rec,
    ExcRegFrame32 *frame,
    Context32 *ctx,
    void *disp_ctx
) {
    (void)disp_ctx;
    if (exc_rec == 0 || frame == 0 || ctx == 0) {
        return 1u; /* ExceptionContinueSearch */
    }
    uint32_t code = exc_rec->ExceptionCode;
    if (code == 0xC0000005u || code == 0xC0000094u) {
        ctx->Eax = 0x5E400000u | (code & 0xFFFFu);
        ctx->Eip = frame->SafeEip;
        ctx->Esp = frame->SafeEsp;
        ctx->Ebp = frame->SafeEbp;
        return 0u; /* ExceptionContinueExecution */
    }
    return 1u; /* ExceptionContinueSearch */
}

/* 2. Guarded SEH function installing & restoring FS:[0x00] on the stack */
SEH32_EXPORT uint32_t __cdecl x86_seh_guarded(uint32_t mode, uint32_t a, uint32_t b) {
    uint32_t args_box[3];
    uint32_t result = 0u;
    args_box[0] = mode;
    args_box[1] = a;
    args_box[2] = b;
    __asm__ volatile (
        "pushl %%ebx\n\t"
        "pushl %%esi\n\t"
        "pushl %%edi\n\t"
        "pushl %%ebp\n\t"
        /* Obtain PIC base in EBX so Handler & SafeEip need 0 HIGHLOW relocs */
        "call 1f\n\t"
        "1:\n\t"
        "popl %%ebx\n\t"
        "movl %%esp, %%edx\n\t"
        "subl $20, %%edx\n\t"          /* SafeEsp = address of ExcRegFrame32 */
        "pushl %%ebp\n\t"              /* +0x10 SafeEbp */
        "pushl %%edx\n\t"              /* +0x0C SafeEsp */
        "leal (2f - 1b)(%%ebx), %%ecx\n\t"
        "pushl %%ecx\n\t"              /* +0x08 SafeEip */
        "leal (_x86_seh_handler - 1b)(%%ebx), %%ecx\n\t"
        "pushl %%ecx\n\t"              /* +0x04 Handler */
        "movl %%fs:0x0, %%ecx\n\t"
        "pushl %%ecx\n\t"              /* +0x00 Next (previous FS:[0]) */
        "movl %%esp, %%fs:0x0\n\t"     /* Install new head in FS:[0x00] */
        /* Call seh_inner_worker(mode, a, b) via ESI (&args_box[0]) */
        "pushl 8(%%esi)\n\t"
        "pushl 4(%%esi)\n\t"
        "pushl 0(%%esi)\n\t"
        "call _seh_inner_worker\n\t"
        "addl $12, %%esp\n\t"
        "2:\n\t"                       /* Landing pad (ESP == &ExcRegFrame32) */
        "popl %%ecx\n\t"
        "movl %%ecx, %%fs:0x0\n\t"     /* Unlink frame: restore previous FS:[0] */
        "addl $16, %%esp\n\t"          /* Pop Handler, SafeEip, SafeEsp, SafeEbp */
        "popl %%ebp\n\t"
        "popl %%edi\n\t"
        "popl %%esi\n\t"
        "popl %%ebx\n\t"
        : "=a"(result)
        : "S"(args_box)
        : "ecx", "edx", "memory", "cc"
    );
    return (result + (a & 0xFFu));
}

/* 3. Unprotected fault negative probe (`FS:[0x00] == 0xFFFFFFFF`) */
SEH32_EXPORT uint32_t __cdecl x86_seh_unhandled(uint32_t a) {
    return seh_inner_worker(1u, a, 0u);
}
