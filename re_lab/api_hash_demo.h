#ifndef API_HASH_DEMO_H
#define API_HASH_DEMO_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define DEMO_EXPORT_API __declspec(dllexport)
#else
#define DEMO_EXPORT_API __attribute__((visibility("default")))
#endif

#if defined(__GNUC__) || defined(__clang__)
#define DEMO_NOINLINE __attribute__((noinline))
#else
#define DEMO_NOINLINE
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Harmloses Bildungs-Beispiel: Stack-Strings & API-Hashing (nur Standard-System-Infos) */
DEMO_EXPORT_API DEMO_NOINLINE size_t   demo_stack_string_a(char *out, size_t cap);
DEMO_EXPORT_API DEMO_NOINLINE size_t   demo_stack_string_xor(char *out, size_t cap);
DEMO_EXPORT_API DEMO_NOINLINE uint32_t demo_hash_fnv1a(const char *s);
DEMO_EXPORT_API DEMO_NOINLINE uint32_t demo_hash_ror13(const char *s);
DEMO_EXPORT_API DEMO_NOINLINE int      demo_check_known_hashes(uint32_t target_hash);

#ifdef __cplusplus
}
#endif

#endif /* API_HASH_DEMO_H */
