#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#define HVM_EXPORT __declspec(dllexport)
#else
#define HVM_EXPORT __attribute__((visibility("default")))
#endif

#define HVM_NOINLINE __attribute__((noinline))

#define HVM_STACK_CAP 32
#define HVM_MAX_STEPS 256

enum {
    HVM_OP_PUSH     = 0x01, /* [imm32]  push imm32 */
    HVM_OP_ADD      = 0x10, /* []       push(lhs + rhs) */
    HVM_OP_XOR      = 0x12, /* []       push(lhs ^ rhs) */
    HVM_OP_ROTL32   = 0x16, /* []       push(rotl32(lhs, rhs & 31)) */
    HVM_OP_RET      = 0x23, /* []       *out = pop(); halt */
    HVM_OP_CALL_API = 0x30  /* [id8]    call harmless Win32 API & push u32 result */
};

enum {
    HVM_API_COMPUTER_NAME_FNV = 1,
    HVM_API_SYSTEM_INFO_PACK  = 2,
    HVM_API_VOLUME_SERIAL     = 3
};

static inline uint32_t hvm_rotl32(uint32_t x, uint32_t r) {
    r &= 31U;
    return r ? ((x << r) | (x >> (32U - r))) : x;
}

static uint32_t hvm_fnv1a(const char *s, size_t n) {
    uint32_t h = 0x811C9DC5U;
    for (size_t i = 0U; i < n; ++i) {
        h ^= (uint8_t)s[i];
        h *= 0x01000193U;
    }
    return h;
}

/* Harmloser Bytecode-Dispatch: 3 System-Info-APIs -> deterministischer 32-Bit-Digest */
static const uint8_t k_sys_digest_bc[] = {
    /* 0x00 */ HVM_OP_PUSH, 0xC5, 0x9D, 0x1C, 0x81, /* push 0x811C9DC5 */
    /* 0x05 */ HVM_OP_CALL_API, HVM_API_COMPUTER_NAME_FNV,
    /* 0x07 */ HVM_OP_XOR,
    /* 0x08 */ HVM_OP_PUSH, 0x07, 0x00, 0x00, 0x00, /* push 7 */
    /* 0x0d */ HVM_OP_ROTL32,
    /* 0x0e */ HVM_OP_CALL_API, HVM_API_SYSTEM_INFO_PACK,
    /* 0x10 */ HVM_OP_ADD,
    /* 0x11 */ HVM_OP_PUSH, 0x0D, 0x00, 0x00, 0x00, /* push 13 */
    /* 0x16 */ HVM_OP_ROTL32,
    /* 0x17 */ HVM_OP_CALL_API, HVM_API_VOLUME_SERIAL,
    /* 0x19 */ HVM_OP_XOR,
    /* 0x1a */ HVM_OP_PUSH, 0xB9, 0x79, 0x37, 0x9E, /* push 0x9E3779B9 */
    /* 0x1f */ HVM_OP_ADD,
    /* 0x20 */ HVM_OP_RET
};

static uint32_t read_u32_le(const uint8_t *p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static uint32_t hvm_call_api(uint8_t api_id, int *ok) {
    *ok = 1;
#ifdef _WIN32
    switch (api_id) {
        case HVM_API_COMPUTER_NAME_FNV: {
            char name[64] = {0};
            DWORD sz = (DWORD)(sizeof(name) - 1U);
            if (GetComputerNameA(name, &sz)) {
                return hvm_fnv1a(name, (size_t)sz);
            }
            return 0U;
        }
        case HVM_API_SYSTEM_INFO_PACK: {
            SYSTEM_INFO si;
            si.dwNumberOfProcessors = 0U;
            si.dwPageSize = 0U;
            GetSystemInfo(&si);
            return (si.dwNumberOfProcessors << 16) ^ si.dwPageSize;
        }
        case HVM_API_VOLUME_SERIAL: {
            DWORD serial = 0U;
            if (GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0)) {
                return (uint32_t)serial;
            }
            return 0U;
        }
        default:
            *ok = 0;
            return 0U;
    }
#else
    (void)api_id;
    *ok = 0;
    return 0U;
#endif
}

HVM_EXPORT HVM_NOINLINE int vm_hybrid_exec(const uint8_t *code, size_t code_len, uint32_t *out_result) {
    uint32_t stack[HVM_STACK_CAP] = {0};
    int32_t sp = 0;
    size_t vip = 0U;
    uint32_t steps = 0U;

    if (!code || code_len == 0U || !out_result) {
        return -1;
    }

    while (vip < code_len && steps < HVM_MAX_STEPS) {
        uint8_t op = code[vip++];
        ++steps;
        switch (op) {
            case HVM_OP_PUSH:
                if (vip + 4U > code_len || sp >= HVM_STACK_CAP) {
                    return -2;
                }
                stack[sp++] = read_u32_le(code + vip);
                vip += 4U;
                break;

            case HVM_OP_ADD:
                if (sp < 2) {
                    return -3;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = lhs + rhs;
                }
                break;

            case HVM_OP_XOR:
                if (sp < 2) {
                    return -3;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = lhs ^ rhs;
                }
                break;

            case HVM_OP_ROTL32:
                if (sp < 2) {
                    return -3;
                }
                {
                    uint32_t rhs = stack[--sp];
                    uint32_t lhs = stack[--sp];
                    stack[sp++] = hvm_rotl32(lhs, rhs);
                }
                break;

            case HVM_OP_CALL_API:
                if (vip + 1U > code_len || sp >= HVM_STACK_CAP) {
                    return -2;
                }
                {
                    uint8_t api_id = code[vip++];
                    int ok = 0;
                    uint32_t val = hvm_call_api(api_id, &ok);
                    if (!ok) {
                        return -4;
                    }
                    stack[sp++] = val;
                }
                break;

            case HVM_OP_RET:
                if (sp < 1) {
                    return -3;
                }
                *out_result = stack[--sp];
                return 0;

            default:
                return -5;
        }
    }
    return -6;
}

HVM_EXPORT HVM_NOINLINE uint32_t vm_run_sys_digest(void) {
    uint32_t out = 0U;
    int rc = vm_hybrid_exec(k_sys_digest_bc, sizeof(k_sys_digest_bc), &out);
    return (rc == 0) ? out : 0U;
}

HVM_EXPORT const char *vm_hybrid_opcode_name(uint8_t op) {
    switch (op) {
        case HVM_OP_PUSH:     return "OP_PUSH";
        case HVM_OP_ADD:      return "OP_ADD";
        case HVM_OP_XOR:      return "OP_XOR";
        case HVM_OP_ROTL32:   return "OP_ROTL32";
        case HVM_OP_RET:      return "OP_RET";
        case HVM_OP_CALL_API: return "OP_CALL_API";
        default:              return "OP_UNKNOWN";
    }
}

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)hinstDLL;
    (void)fdwReason;
    (void)lpvReserved;
    return TRUE;
}
#endif
