#ifndef SYS_OPS_H
#define SYS_OPS_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define EXPORT_API __declspec(dllexport)
#else
#define EXPORT_API __attribute__((visibility("default")))
#endif

#if defined(__GNUC__) || defined(__clang__)
#define NOINLINE __attribute__((noinline))
#else
#define NOINLINE
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t total_bytes;
    uint64_t free_bytes;
    uint64_t fs_id;
    uint64_t raw_block_sectors;
    uint64_t derived_tag;
} DiskMetrics;

typedef struct {
    uint64_t hwid_hash;
    DiskMetrics disk;
    uint32_t disk_mix;
    uint32_t hwid_crc;
    uint64_t folded_pair;
    uint64_t cpu_ram_fp;
    uint64_t session_token;
    uint32_t checksum;
    uint32_t flags;
} SessionState;

/* 10 exportierte DLL- / Shared-Library-Funktionen */
EXPORT_API NOINLINE void fn01_fetch_and_store_hwid(void);
EXPORT_API NOINLINE uint64_t fn02_hash_hwid_param(const char *hwid, size_t len);
EXPORT_API NOINLINE void fn03_fetch_disk_into_struct(DiskMetrics *out);
EXPORT_API NOINLINE uint32_t fn04_mix_disk_params(uint64_t total_bytes, uint64_t free_bytes, uint64_t fs_id);
EXPORT_API NOINLINE void fn05_derive_hwid_key_inplace(uint8_t *buf, size_t len, uint64_t disk_seed);
EXPORT_API NOINLINE double fn06_fetch_system_score(void);
EXPORT_API NOINLINE int fn07_fold_hwid_and_disk(const char *hwid, uint64_t total_bytes, uint32_t *out_crc, uint64_t *out_folded);
EXPORT_API NOINLINE void fn08_fetch_and_scramble_hostinfo(char *out_buf, size_t out_cap);
EXPORT_API NOINLINE uint64_t fn09_fetch_cpu_ram_fingerprint(uint32_t salt);
EXPORT_API NOINLINE int fn10_update_session_state(SessionState *state, uint32_t extra_rounds);

#ifdef __cplusplus
}
#endif

#endif /* SYS_OPS_H */
