#ifndef OBF_BENCH_H
#define OBF_BENCH_H

#include <stdint.h>

#ifdef _WIN32
#define BENCH_EXPORT_API __declspec(dllexport)
#else
#define BENCH_EXPORT_API __attribute__((visibility("default")))
#endif

#if defined(__GNUC__) || defined(__clang__)
#define BENCH_NOINLINE __attribute__((noinline))
#else
#define BENCH_NOINLINE
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Clean baselines (hackyboiz bitwise + fn04_mix_disk_params) */
BENCH_EXPORT_API BENCH_NOINLINE uint32_t clean_bitwise(uint32_t a, uint32_t b, uint32_t flag);
BENCH_EXPORT_API BENCH_NOINLINE uint32_t clean_mix(uint64_t total, uint64_t free_b, uint64_t fs_id);

/* Multi-layered Mixed Boolean-Arithmetic (MBA) variants */
BENCH_EXPORT_API BENCH_NOINLINE uint32_t mba_bitwise(uint32_t a, uint32_t b, uint32_t flag);
BENCH_EXPORT_API BENCH_NOINLINE uint32_t mba_mix(uint64_t total, uint64_t free_b, uint64_t fs_id);

/* Control-Flow-Flattening (CFF) + Opaque Predicates + MBA state updates */
BENCH_EXPORT_API BENCH_NOINLINE uint32_t cff_bitwise(uint32_t a, uint32_t b, uint32_t flag);
BENCH_EXPORT_API BENCH_NOINLINE uint32_t cff_mix(uint64_t total, uint64_t free_b, uint64_t fs_id);

#ifdef __cplusplus
}
#endif

#endif /* OBF_BENCH_H */
