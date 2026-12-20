#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

/* Minimal x64 SEH handler matching Windows EXCEPTION_ROUTINE signature.
 * Layout matches winnt.h EXCEPTION_RECORD, CONTEXT (relevant offsets),
 * and DISPATCHER_CONTEXT:
 *   EXCEPTION_RECORD: ExceptionCode @ +0x00 (u32), ExceptionAddress @ +0x10 (u64)
 *   CONTEXT (x64):    Rax @ +0x78 (u64), Rip @ +0xF8 (u64)
 *   DISPATCHER_CTX:   ImageBase @ +0x08 (u64), HandlerData @ +0x28 (u64)
 */
#define EH_CODE_ACCESS_VIOLATION   0xC0000005U
#define EH_CODE_INT_DIVIDE_BY_ZERO 0xC0000094U
#define EH_RECOVERY_AV             0xEC000005U
#define EH_RECOVERY_DIV0           0xEC000094U

typedef struct EhHandlerPayload {
    uint32_t magic;
    uint32_t landing_pad_rva;
} EhHandlerPayload;

#ifdef _WIN32
__attribute__((used, noinline))
EXCEPTION_DISPOSITION eh_custom_handler(
    PEXCEPTION_RECORD exc_rec,
    ULONG64 establisher_frame,
    PCONTEXT ctx_rec,
    PDISPATCHER_CONTEXT disp_ctx)
{
    (void)establisher_frame;
    if (!exc_rec || !ctx_rec || !disp_ctx) {
        return ExceptionContinueSearch;
    }
    uint32_t code = exc_rec->ExceptionCode;
    if (code != EH_CODE_ACCESS_VIOLATION && code != EH_CODE_INT_DIVIDE_BY_ZERO) {
        return ExceptionContinueSearch;
    }
    const EhHandlerPayload *payload = (const EhHandlerPayload *)disp_ctx->HandlerData;
    if (!payload || payload->magic != 0x5E480001U || payload->landing_pad_rva == 0U) {
        return ExceptionContinueSearch;
    }
    ctx_rec->Rip = disp_ctx->ImageBase + (ULONG64)payload->landing_pad_rva;
    ctx_rec->Rax = (code == EH_CODE_ACCESS_VIOLATION) ? EH_RECOVERY_AV : EH_RECOVERY_DIV0;
    return ExceptionContinueExecution;
}

/* Echte PE64 .pdata/.xdata SEH-Frames via MinGW-w64 GAS `.seh_*`-Direktiven:
 *   eh_outer (UNW_FLAG_EHANDLER = 0x01 -> eh_custom_handler)
 *     -> eh_mid (UNW_FLAG_NHANDLER, ueberschreibt rbx)
 *       -> eh_inner (UNW_FLAG_NHANDLER, ueberschreibt rbx/rbp/r12, Fault bei mode 1/2)
 *   eh_unhandled_entry (UNW_FLAG_NHANDLER -> eh_inner(1, value))
 */
__asm__(
    ".text\n"
    ".p2align 4\n"
    ".globl eh_inner\n"
    ".def eh_inner; .scl 2; .type 32; .endef\n"
    ".seh_proc eh_inner\n"
    "eh_inner:\n"
    "    push %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    push %rbp\n"
    "    .seh_pushreg %rbp\n"
    "    push %r12\n"
    "    .seh_pushreg %r12\n"
    "    sub $0x20, %rsp\n"
    "    .seh_stackalloc 0x20\n"
    "    .seh_endprologue\n"
    "    mov $0xDEAD1111, %ebx\n"
    "    mov $0xDEAD2222, %ebp\n"
    "    mov $0xDEAD3333, %r12d\n"
    "    cmp $1, %ecx\n"
    "    je .Leh_fault_av\n"
    "    cmp $2, %ecx\n"
    "    je .Leh_fault_div0\n"
    "    lea 7(%rdx), %eax\n"
    "    jmp .Leh_inner_ret\n"
    ".Leh_fault_av:\n"
    "    xor %eax, %eax\n"
    "    mov (%rax), %eax\n"
    "    jmp .Leh_inner_ret\n"
    ".Leh_fault_div0:\n"
    "    mov %edx, %eax\n"
    "    xor %edx, %edx\n"
    "    xor %ecx, %ecx\n"
    "    div %ecx\n"
    ".Leh_inner_ret:\n"
    "    add $0x20, %rsp\n"
    "    pop %r12\n"
    "    pop %rbp\n"
    "    pop %rbx\n"
    "    ret\n"
    ".seh_endproc\n"

    ".p2align 4\n"
    ".globl eh_mid\n"
    ".def eh_mid; .scl 2; .type 32; .endef\n"
    ".seh_proc eh_mid\n"
    "eh_mid:\n"
    "    push %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    push %r13\n"
    "    .seh_pushreg %r13\n"
    "    sub $0x28, %rsp\n"
    "    .seh_stackalloc 0x28\n"
    "    .seh_endprologue\n"
    "    mov $0x1111AAAA, %ebx\n"
    "    mov $0x3333CCCC, %r13d\n"
    "    call eh_inner\n"
    "    add $0x10, %eax\n"
    "    add $0x28, %rsp\n"
    "    pop %r13\n"
    "    pop %rbx\n"
    "    ret\n"
    ".seh_endproc\n"

    ".p2align 4\n"
    ".globl eh_outer\n"
    ".def eh_outer; .scl 2; .type 32; .endef\n"
    ".seh_proc eh_outer\n"
    "eh_outer:\n"
    "    push %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    push %rbp\n"
    "    .seh_pushreg %rbp\n"
    "    push %r12\n"
    "    .seh_pushreg %r12\n"
    "    sub $0x20, %rsp\n"
    "    .seh_stackalloc 0x20\n"
    "    .seh_endprologue\n"
    "    mov $0xAAAA1111, %ebx\n"
    "    mov $0xBBBB2222, %ebp\n"
    "    mov $0xCCCC3333, %r12d\n"
    "    call eh_mid\n"
    "    add $0x100, %eax\n"
    "    jmp .Leh_outer_epilogue\n"
    ".Leh_outer_recover:\n"
    "    xor %ebx, %eax\n"
    "    xor %ebp, %eax\n"
    "    xor %r12d, %eax\n"
    ".Leh_outer_epilogue:\n"
    "    add $0x20, %rsp\n"
    "    pop %r12\n"
    "    pop %rbp\n"
    "    pop %rbx\n"
    "    ret\n"
    "    .seh_handler eh_custom_handler, @except\n"
    "    .seh_handlerdata\n"
    "    .long 0x5E480001\n"
    "    .rva .Leh_outer_recover\n"
    "    .text\n"
    ".seh_endproc\n"

    ".p2align 4\n"
    ".globl eh_unhandled_entry\n"
    ".def eh_unhandled_entry; .scl 2; .type 32; .endef\n"
    ".seh_proc eh_unhandled_entry\n"
    "eh_unhandled_entry:\n"
    "    push %rbx\n"
    "    .seh_pushreg %rbx\n"
    "    sub $0x20, %rsp\n"
    "    .seh_stackalloc 0x20\n"
    "    .seh_endprologue\n"
    "    mov %ecx, %edx\n"
    "    mov $1, %ecx\n"
    "    call eh_inner\n"
    "    add $0x20, %rsp\n"
    "    pop %rbx\n"
    "    ret\n"
    ".seh_endproc\n"

    ".section .drectve, \"yn\"\n"
    ".ascii \" -export:eh_outer -export:eh_mid -export:eh_inner -export:eh_unhandled_entry\"\n"
    ".text\n"
);

BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
