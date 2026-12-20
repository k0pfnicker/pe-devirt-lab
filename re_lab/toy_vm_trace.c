#include "toy_stack_vm.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_EVENTS 1024

typedef struct {
    VmTraceEvent events[MAX_EVENTS];
    size_t count;
    int overflow;
} TraceBuf;

static uint32_t ref_rotl32(uint32_t x, uint32_t s) {
    uint32_t n = s & 31u;
    return n == 0u ? x : ((x << n) | (x >> (32u - n)));
}

static uint32_t ref_pure_mix(uint32_t x) {
    uint32_t t = x ^ 0xA3C59AC3u;
    t = ref_rotl32(t, 7u);
    return t + 0x9E3779B9u;
}

static uint32_t ref_bitwise_func(uint32_t a, uint32_t b, uint32_t flag) {
    if (flag == 0u) {
        return a & b;
    } else if (flag == 1u) {
        return a | b;
    } else {
        return a ^ b;
    }
}

static void record_event(const VmTraceEvent *ev, void *ctx) {
    TraceBuf *tb = (TraceBuf *)ctx;
    if (tb->count >= MAX_EVENTS) {
        tb->overflow = 1;
        return;
    }
    tb->events[tb->count++] = *ev;
}

/* Prueft statisch, dass jedes JZ/JMP-Ziel auf einer Instruktionsgrenze liegt */
static void verify_bytecode_targets(const char *name, const uint8_t *code, size_t len) {
    uint8_t is_boundary[512];
    size_t pos = 0;

    assert(len <= sizeof(is_boundary));
    memset(is_boundary, 0, sizeof(is_boundary));

    while (pos < len) {
        uint8_t ilen = vm_opcode_len(code[pos]);
        assert(ilen > 0);
        assert(pos + ilen <= len);
        is_boundary[pos] = 1;
        pos += ilen;
    }
    assert(pos == len);

    pos = 0;
    while (pos < len) {
        uint8_t op = code[pos];
        uint8_t ilen = vm_opcode_len(op);
        if (op == OP_JZ || op == OP_JMP) {
            uint32_t target = (uint32_t)code[pos + 1]
                            | ((uint32_t)code[pos + 2] << 8)
                            | ((uint32_t)code[pos + 3] << 16)
                            | ((uint32_t)code[pos + 4] << 24);
            if (target >= len || !is_boundary[target]) {
                fprintf(stderr, "FEHLER: %s @ 0x%04zx -> ungueltiges Ziel 0x%04x\n",
                        name, pos, target);
                exit(2);
            }
        }
        pos += ilen;
    }
}

/* Stichproben- + Eckwert-Pruefung der MBA-Aequivalenz ohne Trace-Overhead */
static void verify_semantics(void) {
    static const uint32_t mix_vals[] = {
        0x00000000u, 0xFFFFFFFFu, 0x12345678u, 0xA3C59AC3u,
        0x80000000u, 0x7FFFFFFFu, 0xDEADBEEFu, 0x00000001u
    };
    static const uint32_t bw_pairs[][2] = {
        {0x00000000u, 0x00000000u},
        {0xFFFFFFFFu, 0xFFFFFFFFu},
        {0xF0F0AA55u, 0x0FF055AAu},
        {0x80000000u, 0x7FFFFFFFu},
        {0x12345678u, 0x9ABCDEF0u},
        {0x00000001u, 0xFFFFFFFFu}
    };
    size_t i, j;

    vm_set_trace_hook(NULL, NULL);

    for (i = 0; i < sizeof(mix_vals) / sizeof(mix_vals[0]); i++) {
        uint32_t x = mix_vals[i];
        uint32_t got = vm_pure_mix(x);
        uint32_t exp = ref_pure_mix(x);
        if (got != exp) {
            fprintf(stderr, "MISMATCH vm_pure_mix(0x%08x): got=0x%08x exp=0x%08x\n",
                    x, got, exp);
            exit(3);
        }
    }

    for (i = 0; i < sizeof(bw_pairs) / sizeof(bw_pairs[0]); i++) {
        uint32_t a = bw_pairs[i][0];
        uint32_t b = bw_pairs[i][1];
        for (j = 0; j < 4; j++) {
            uint32_t flag = (uint32_t)j;
            uint32_t got = vm_bitwise_func(a, b, flag);
            uint32_t exp = ref_bitwise_func(a, b, flag);
            if (got != exp) {
                fprintf(stderr,
                        "MISMATCH vm_bitwise_func(0x%08x, 0x%08x, %u): got=0x%08x exp=0x%08x\n",
                        a, b, flag, got, exp);
                exit(3);
            }
        }
    }

    /* Zusaetzlicher deterministischer Xorshift32-Stresstest (1024 Faelle) */
    {
        uint32_t st = 0xC0FFEE42u;
        for (i = 0; i < 1024; i++) {
            uint32_t a, b, flag;
            st ^= st << 13; st ^= st >> 17; st ^= st << 5; a = st;
            st ^= st << 13; st ^= st >> 17; st ^= st << 5; b = st;
            flag = (uint32_t)(i % 4u);
            assert(vm_pure_mix(a) == ref_pure_mix(a));
            assert(vm_bitwise_func(a, b, flag) == ref_bitwise_func(a, b, flag));
        }
    }
}

static void write_bytes_hex(FILE *fp, const uint8_t *buf, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (i > 0) fputc(' ', fp);
        fprintf(fp, "%02x", buf[i]);
    }
}

static void write_bytecode_compact(FILE *fp, const uint8_t *buf, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        fprintf(fp, "%02x", buf[i]);
    }
}

static void emit_trace_file(const char *path,
                            const char *func_name,
                            const uint32_t *args,
                            size_t argc,
                            uint32_t expected,
                            uint32_t ret_value,
                            size_t t_semantic_min_ops,
                            const uint8_t *code,
                            size_t code_len,
                            const TraceBuf *tb) {
    FILE *fp = fopen(path, "w");
    size_t i, branch_cnt = 0, first_br = 1;
    uint32_t primary_vbraddr = 0;
    int has_primary_vbraddr = 0;

    if (!fp) {
        perror(path);
        exit(4);
    }

    for (i = 0; i < tb->count; i++) {
        const VmTraceEvent *ev = &tb->events[i];
        if (ev->is_branch) {
            branch_cnt++;
        }
        if (!has_primary_vbraddr && ev->has_vbraddr && ev->opcode == OP_JZ) {
            primary_vbraddr = ev->vbraddr;
            has_primary_vbraddr = 1;
        }
    }

    fprintf(fp, "# re_lab toy_stack_vm trace (hackyboiz r:/i:-style + vbraddr)\n");
    fprintf(fp, "# META_JSON: {\"schema\":\"re_lab.toy_vm_trace.v1\",\"function\":\"%s\",\"args\":[",
            func_name);
    for (i = 0; i < argc; i++) {
        if (i > 0) fputc(',', fp);
        fprintf(fp, "%u", args[i]);
    }
    fprintf(fp, "],\"args_hex\":[");
    for (i = 0; i < argc; i++) {
        if (i > 0) fputc(',', fp);
        fprintf(fp, "\"0x%08x\"", args[i]);
    }
    fprintf(fp, "],\"expected\":%u,\"expected_hex\":\"0x%08x\",\"ret_value\":%u,\"ret_value_hex\":\"0x%08x\",\"match\":%s",
            expected, expected, ret_value, ret_value, (expected == ret_value) ? "true" : "false");
    fprintf(fp, ",\"bytecode_len\":%zu,\"t_prime_vm_ops\":%zu,\"t_semantic_min_ops\":%zu,\"amplification\":%.2f,\"branch_events\":%zu",
            code_len, tb->count, t_semantic_min_ops,
            (double)tb->count / (double)t_semantic_min_ops, branch_cnt);
    if (has_primary_vbraddr) {
        fprintf(fp, ",\"vbraddr\":\"0x%04x\"", primary_vbraddr);
    } else {
        fprintf(fp, ",\"vbraddr\":null");
    }
    fprintf(fp, ",\"vbraddrs\":[");
    for (i = 0; i < tb->count; i++) {
        const VmTraceEvent *ev = &tb->events[i];
        if (!ev->has_vbraddr) continue;
        if (!first_br) fputc(',', fp);
        first_br = 0;
        fprintf(fp,
                "{\"step\":%u,\"vip\":\"0x%04x\",\"op\":\"%s\",\"vbraddr\":\"0x%04x\",\"fallthrough\":\"0x%04x\",\"taken\":%d,\"zf\":%u}",
                ev->step, ev->vip, vm_opcode_name(ev->opcode),
                ev->vbraddr, ev->fallthrough, ev->taken, ev->zf_after);
    }
    fprintf(fp, "],\"bytecode_hex\":\"");
    write_bytecode_compact(fp, code, code_len);
    fprintf(fp, "\"}\n");

    for (i = 0; i < tb->count; i++) {
        const VmTraceEvent *ev = &tb->events[i];
        size_t r;
        fprintf(fp, "r: step=%u;vip=0x%04x;sp=%d;tos=0x%08x;zf=%u",
                ev->step, ev->vip, ev->sp_before, ev->tos_before, ev->zf_before);
        for (r = 0; r < TOY_VM_REG_COUNT; r++) {
            fprintf(fp, ";r%zu=0x%08x", r, ev->regs_before[r]);
        }
        fputc('\n', fp);

        fprintf(fp, "i: vip=0x%04x;op=%s;code=0x%02x;bytes=",
                ev->vip, vm_opcode_name(ev->opcode), ev->opcode);
        write_bytes_hex(fp, ev->insn_bytes, ev->insn_len);
        if (ev->has_imm) {
            fprintf(fp, ";imm=0x%08x", ev->imm);
        }
        if (ev->has_binop) {
            fprintf(fp, ";lhs=0x%08x;rhs=0x%08x", ev->lhs, ev->rhs);
            if (ev->opcode != OP_CMP) {
                fprintf(fp, ";res=0x%08x", ev->result);
            }
        } else if (ev->has_unary) {
            fprintf(fp, ";val=0x%08x;res=0x%08x", ev->lhs, ev->result);
        } else if (ev->opcode == OP_RET) {
            fprintf(fp, ";ret=0x%08x", ev->result);
        } else if (ev->opcode == OP_LOAD_ARG || ev->opcode == OP_LOAD_REG ||
                   ev->opcode == OP_STORE_REG || ev->opcode == OP_PUSH ||
                   ev->opcode == OP_DUP || ev->opcode == OP_POP) {
            fprintf(fp, ";val=0x%08x", ev->result);
        }
        if (ev->opcode == OP_CMP) {
            fprintf(fp, ";zf_after=%u", ev->zf_after);
        }
        if (ev->has_vbraddr) {
            fprintf(fp, ";vbraddr=0x%04x;fallthrough=0x%04x", ev->vbraddr, ev->fallthrough);
        }
        if (ev->opcode == OP_JZ || ev->opcode == OP_JMP) {
            fprintf(fp, ";taken=%d", ev->taken);
        }
        fprintf(fp, ";sp_after=%d;tos_after=0x%08x;is_branch=%d;next_vip=0x%04x",
                ev->sp, ev->tos, ev->is_branch, ev->next_vip);
        if (ev->halted) {
            fprintf(fp, ";halted=1");
        }
        fputc('\n', fp);
    }

    if (fclose(fp) != 0) {
        perror(path);
        exit(5);
    }
}

static void run_and_emit(const char *path,
                         const char *func_name,
                         const uint32_t *args,
                         size_t argc,
                         uint32_t expected,
                         size_t t_semantic_min_ops,
                         const uint8_t *code,
                         size_t code_len,
                         int is_pure_mix) {
    TraceBuf tb;
    uint32_t ret = 0;

    memset(&tb, 0, sizeof(tb));
    vm_set_trace_hook(record_event, &tb);
    if (is_pure_mix) {
        ret = vm_pure_mix(args[0]);
    } else {
        ret = vm_bitwise_func(args[0], args[1], args[2]);
    }
    vm_set_trace_hook(NULL, NULL);

    assert(!tb.overflow);
    assert(tb.count > 0);
    assert(tb.events[tb.count - 1].opcode == OP_RET);
    assert(tb.events[tb.count - 1].result == ret);
    assert(ret == expected);

    emit_trace_file(path, func_name, args, argc, expected, ret,
                    t_semantic_min_ops, code, code_len, &tb);

    printf("%-28s ret=0x%08x exp=0x%08x T'=%3zu T=%zu (%.2fx)\n",
           path, ret, expected, tb.count, t_semantic_min_ops,
           (double)tb.count / (double)t_semantic_min_ops);
}

int main(int argc, char **argv) {
    const char *out_dir = (argc > 1) ? argv[1] : "traces";
    size_t pm_len = 0, bw_len = 0;
    const uint8_t *pm_code = vm_get_pure_mix_bytecode(&pm_len);
    const uint8_t *bw_code = vm_get_bitwise_bytecode(&bw_len);
    char path[512];
    uint32_t args_pm[1] = {0x12345678u};
    uint32_t args_bw0[3] = {0xF0F0AA55u, 0x0FF055AAu, 0u};
    uint32_t args_bw1[3] = {0xF0F0AA55u, 0x0FF055AAu, 1u};
    uint32_t args_bw2[3] = {0xF0F0AA55u, 0x0FF055AAu, 2u};

    verify_bytecode_targets("pure_mix", pm_code, pm_len);
    verify_bytecode_targets("bitwise", bw_code, bw_len);
    verify_semantics();

    snprintf(path, sizeof(path), "%s/pure_mix.trace", out_dir);
    run_and_emit(path, "vm_pure_mix", args_pm, 1,
                 ref_pure_mix(args_pm[0]), 3u, pm_code, pm_len, 1);

    snprintf(path, sizeof(path), "%s/bitwise_f0.trace", out_dir);
    run_and_emit(path, "vm_bitwise_func", args_bw0, 3,
                 ref_bitwise_func(args_bw0[0], args_bw0[1], args_bw0[2]), 2u, bw_code, bw_len, 0);

    snprintf(path, sizeof(path), "%s/bitwise_f1.trace", out_dir);
    run_and_emit(path, "vm_bitwise_func", args_bw1, 3,
                 ref_bitwise_func(args_bw1[0], args_bw1[1], args_bw1[2]), 3u, bw_code, bw_len, 0);

    snprintf(path, sizeof(path), "%s/bitwise_f2.trace", out_dir);
    run_and_emit(path, "vm_bitwise_func", args_bw2, 3,
                 ref_bitwise_func(args_bw2[0], args_bw2[1], args_bw2[2]), 3u, bw_code, bw_len, 0);

    return 0;
}
