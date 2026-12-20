#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "sys_ops.h"
#include "vmp_markers.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <dirent.h>
#include <sys/statvfs.h>
#include <sys/utsname.h>
#include <unistd.h>
#endif

/*
 * Interner Cache, der von fn01 befuellt und von fn10 gelesen wird.
 * Hinweis (Demo-Design): nicht threadsicher; parallele Aufrufe auf fn01/fn10
 * muessen durch den Aufrufer synchronisiert werden.
 */
static uint64_t g_cached_hwid_hash = 0;
static char g_cached_hwid_raw[128] = {0};

#ifdef _WIN32
BOOL WINAPI DllMain(HINSTANCE hinstDLL, DWORD fdwReason, LPVOID lpvReserved) {
    (void)lpvReserved;
    if (fdwReason == DLL_PROCESS_ATTACH) {
        (void)DisableThreadLibraryCalls(hinstDLL);
    }
    return TRUE;
}
#endif

/* --- Interne Bit-Helfer --- */

static inline uint64_t rotl64(uint64_t x, unsigned int r) {
    r &= 63U;
    return r ? ((x << r) | (x >> (64U - r))) : x;
}

static inline uint64_t rotr64(uint64_t x, unsigned int r) {
    r &= 63U;
    return r ? ((x >> r) | (x << (64U - r))) : x;
}

static inline uint8_t rotl8(uint8_t x, unsigned int r) {
    r &= 7U;
    return r ? (uint8_t)((x << r) | (x >> (8U - r))) : x;
}

static inline unsigned int popcount64(uint64_t x) {
    unsigned int count = 0;
    while (x != 0) {
        x &= (x - 1U);
        count++;
    }
    return count;
}

static uint32_t reverse_bits32(uint32_t v) {
    v = ((v >> 1) & 0x55555555U) | ((v & 0x55555555U) << 1);
    v = ((v >> 2) & 0x33333333U) | ((v & 0x33333333U) << 2);
    v = ((v >> 4) & 0x0F0F0F0FU) | ((v & 0x0F0F0F0FU) << 4);
    v = ((v >> 8) & 0x00FF00FFU) | ((v & 0x00FF00FFU) << 8);
    return (v >> 16) | (v << 16);
}

static void trim_newline(char *s) {
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
        s[--n] = '\0';
    }
}

/* --- Plattform-Abstraktion (Windows Win32 / Linux POSIX) --- */

#ifdef _WIN32

static int read_reg_string_a(HKEY root, const char *subkey, const char *value_name, char *out, size_t cap) {
    if (!out || cap == 0) {
        return 0;
    }
    out[0] = '\0';

    HKEY hkey = NULL;
    if (RegOpenKeyExA(root, subkey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) {
        return 0;
    }
    DWORD type = 0;
    size_t max_bytes = cap - 1;
    const size_t max_dword = (size_t)(~(DWORD)0);
    if (max_bytes > max_dword) {
        max_bytes = max_dword;
    }
    DWORD size = (DWORD)max_bytes;
    LONG rc = RegQueryValueExA(hkey, value_name, NULL, &type, (LPBYTE)out, &size);
    RegCloseKey(hkey);
    if (rc != ERROR_SUCCESS || (type != REG_SZ && type != REG_EXPAND_SZ)) {
        out[0] = '\0';
        return 0;
    }
    size_t term = ((size_t)size < cap) ? (size_t)size : (cap - 1);
    out[term] = '\0';
    trim_newline(out);
    return out[0] != '\0';
}

static void read_machine_id_internal(char *out, size_t cap) {
    if (cap == 0) {
        return;
    }
    out[0] = '\0';
    if (read_reg_string_a(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Cryptography", "MachineGuid", out, cap)) {
        return;
    }
    DWORD n = (DWORD)(cap - 1);
    if (GetComputerNameA(out, &n)) {
        out[cap - 1] = '\0';
        return;
    }
    snprintf(out, cap, "fallback-win-0000");
}

static void read_disk_internal(DiskMetrics *out) {
    ULARGE_INTEGER free_avail;
    ULARGE_INTEGER total_bytes;
    ULARGE_INTEGER total_free;
    memset(&free_avail, 0, sizeof(free_avail));
    memset(&total_bytes, 0, sizeof(total_bytes));
    memset(&total_free, 0, sizeof(total_free));

    if (GetDiskFreeSpaceExA("C:\\", &free_avail, &total_bytes, &total_free)) {
        out->total_bytes = (uint64_t)total_bytes.QuadPart;
        out->free_bytes = (uint64_t)free_avail.QuadPart;
    } else {
        out->total_bytes = 0;
        out->free_bytes = 0;
    }

    DWORD serial = 0;
    if (GetVolumeInformationA("C:\\", NULL, 0, &serial, NULL, NULL, NULL, 0)) {
        out->fs_id = (uint64_t)serial;
    } else {
        out->fs_id = 0x13572468ULL;
    }
    out->raw_block_sectors = out->total_bytes / 512ULL;
}

static void read_host_pair_internal(char *host, size_t host_cap, char *os_name, size_t os_cap, char *arch, size_t arch_cap) {
    if (!host || host_cap == 0 || !os_name || os_cap == 0 || !arch || arch_cap == 0) {
        return;
    }
    DWORD n = (DWORD)(host_cap - 1);
    if (!GetComputerNameA(host, &n)) {
        snprintf(host, host_cap, "unknown");
    }
    snprintf(os_name, os_cap, "Windows");

    SYSTEM_INFO si;
    GetNativeSystemInfo(&si);
    switch (si.wProcessorArchitecture) {
        case PROCESSOR_ARCHITECTURE_AMD64:
            snprintf(arch, arch_cap, "x86_64");
            break;
        case PROCESSOR_ARCHITECTURE_ARM64:
            snprintf(arch, arch_cap, "arm64");
            break;
        case PROCESSOR_ARCHITECTURE_INTEL:
            snprintf(arch, arch_cap, "x86");
            break;
        default:
            snprintf(arch, arch_cap, "unknown");
            break;
    }
}

static void read_sys_resources_internal(uint64_t *cores, uint64_t *ram_bytes, uint64_t *page_size,
                                        double *disk_ratio, uint64_t *rel_bits, uint32_t *model_hash) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    *cores = si.dwNumberOfProcessors > 0 ? (uint64_t)si.dwNumberOfProcessors : 1ULL;
    *page_size = si.dwPageSize > 0 ? (uint64_t)si.dwPageSize : 4096ULL;

    MEMORYSTATUSEX ms;
    memset(&ms, 0, sizeof(ms));
    ms.dwLength = sizeof(ms);
    if (GlobalMemoryStatusEx(&ms)) {
        *ram_bytes = (uint64_t)ms.ullTotalPhys;
    } else {
        *ram_bytes = 1024ULL * 1024ULL * 1024ULL;
    }

    ULARGE_INTEGER avail, total, tfree;
    if (GetDiskFreeSpaceExA("C:\\", &avail, &total, &tfree) && total.QuadPart > 0) {
        *disk_ratio = (double)avail.QuadPart / (double)total.QuadPart;
    } else {
        *disk_ratio = 0.5;
    }

    char build[64] = {0};
    *rel_bits = 0;
    if (read_reg_string_a(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild", build, sizeof(build))) {
        for (size_t i = 0; build[i] != '\0'; ++i) {
            *rel_bits = (*rel_bits * 33ULL) ^ (uint8_t)build[i];
        }
    }

    *model_hash = 0x811C9DC5U;
    char cpu_name[256] = {0};
    if (read_reg_string_a(HKEY_LOCAL_MACHINE, "HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0", "ProcessorNameString", cpu_name, sizeof(cpu_name))) {
        for (size_t i = 0; cpu_name[i] != '\0'; ++i) {
            *model_hash ^= (uint8_t)cpu_name[i];
            *model_hash *= 0x01000193U;
        }
    }
}

#else /* POSIX / Linux */

static void read_machine_id_internal(char *out, size_t cap) {
    const char *paths[] = {
        "/etc/machine-id",
        "/var/lib/dbus/machine-id",
        NULL
    };
    if (cap == 0) {
        return;
    }
    out[0] = '\0';

    for (size_t i = 0; paths[i] != NULL; ++i) {
        FILE *fp = fopen(paths[i], "r");
        if (!fp) {
            continue;
        }
        if (fgets(out, (int)cap, fp) != NULL) {
            trim_newline(out);
            fclose(fp);
            if (out[0] != '\0') {
                return;
            }
        } else {
            fclose(fp);
        }
    }

    if (gethostname(out, cap - 1) != 0) {
        snprintf(out, cap, "fallback-host-0000");
    }
    out[cap - 1] = '\0';
}

static uint64_t read_first_block_sectors(void) {
    DIR *dir = opendir("/sys/block");
    if (!dir) {
        return 0;
    }

    uint64_t sectors = 0;
    struct dirent *ent;
    while ((ent = readdir(dir)) != NULL) {
        if (ent->d_name[0] == '.') {
            continue;
        }
        if (strncmp(ent->d_name, "loop", 4) == 0 || strncmp(ent->d_name, "ram", 3) == 0) {
            continue;
        }
        char path[512];
        int written = snprintf(path, sizeof(path), "/sys/block/%s/size", ent->d_name);
        if (written < 0 || (size_t)written >= sizeof(path)) {
            continue;
        }
        FILE *fp = fopen(path, "r");
        if (!fp) {
            continue;
        }
        unsigned long long val = 0;
        if (fscanf(fp, "%llu", &val) == 1 && val > 0) {
            sectors = (uint64_t)val;
            fclose(fp);
            break;
        }
        fclose(fp);
    }

    closedir(dir);
    return sectors;
}

static void read_disk_internal(DiskMetrics *out) {
    struct statvfs st;
    memset(&st, 0, sizeof(st));
    if (statvfs("/", &st) == 0) {
        uint64_t frsize = st.f_frsize ? (uint64_t)st.f_frsize : (uint64_t)st.f_bsize;
        out->total_bytes = (uint64_t)st.f_blocks * frsize;
        out->free_bytes = (uint64_t)st.f_bavail * frsize;
        out->fs_id = (uint64_t)st.f_fsid;
    } else {
        out->total_bytes = 0;
        out->free_bytes = 0;
        out->fs_id = 0x13572468ULL;
    }
    out->raw_block_sectors = read_first_block_sectors();
}

static void read_host_pair_internal(char *host, size_t host_cap, char *os_name, size_t os_cap, char *arch, size_t arch_cap) {
    if (!host || host_cap == 0 || !os_name || os_cap == 0 || !arch || arch_cap == 0) {
        return;
    }
    if (gethostname(host, host_cap - 1) != 0) {
        snprintf(host, host_cap, "unknown");
    }
    host[host_cap - 1] = '\0';

    struct utsname un;
    memset(&un, 0, sizeof(un));
    if (uname(&un) != 0) {
        snprintf(os_name, os_cap, "Linux");
        snprintf(arch, arch_cap, "x86_64");
    } else {
        snprintf(os_name, os_cap, "%s", un.sysname);
        snprintf(arch, arch_cap, "%s", un.machine);
    }
}

static void read_sys_resources_internal(uint64_t *cores, uint64_t *ram_bytes, uint64_t *page_size,
                                        double *disk_ratio, uint64_t *rel_bits, uint32_t *model_hash) {
    long c = sysconf(_SC_NPROCESSORS_ONLN);
    long p = sysconf(_SC_PHYS_PAGES);
    long ps = sysconf(_SC_PAGESIZE);

    *cores = (c > 0) ? (uint64_t)c : 1ULL;
    *page_size = (ps > 0) ? (uint64_t)ps : 4096ULL;
    *ram_bytes = (p > 0 && ps > 0) ? ((uint64_t)p * (uint64_t)ps) : (1024ULL * 1024ULL * 1024ULL);

    struct statvfs st;
    memset(&st, 0, sizeof(st));
    if (statvfs("/", &st) == 0 && st.f_blocks > 0) {
        *disk_ratio = (double)st.f_bavail / (double)st.f_blocks;
    } else {
        *disk_ratio = 0.5;
    }

    struct utsname un;
    *rel_bits = 0;
    if (uname(&un) == 0) {
        for (size_t i = 0; un.release[i] != '\0'; ++i) {
            *rel_bits = (*rel_bits * 33ULL) ^ (uint8_t)un.release[i];
        }
    }

    *model_hash = 0x811C9DC5U;
    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (fp) {
        char line[256];
        while (fgets(line, sizeof(line), fp) != NULL) {
            if (strncmp(line, "model name", 10) == 0) {
                for (size_t i = 0; line[i] != '\0'; ++i) {
                    *model_hash ^= (uint8_t)line[i];
                    *model_hash *= 0x01000193U;
                }
                break;
            }
        }
        fclose(fp);
    }
}

#endif /* _WIN32 */

/* --- 10 exportierte Beispiel-Funktionen --- */

/*
 * 1) Holt HWID selbst, gibt nichts zurueck, schreibt in internen Cache.
 *    Transformation: FNV-1a-aehnliche Mischung + rotl64 + Addition.
 */
EXPORT_API NOINLINE void fn01_fetch_and_store_hwid(void) {
    VMP_BEGIN_MUT(1, "fn01_fetch_and_store_hwid");
    read_machine_id_internal(g_cached_hwid_raw, sizeof(g_cached_hwid_raw));

    uint64_t h = 0xCBF29CE484222325ULL;
    size_t len = strlen(g_cached_hwid_raw);
    for (size_t i = 0; i < len; ++i) {
        uint64_t b = (uint8_t)g_cached_hwid_raw[i];
        h ^= b;
        h *= 0x100000001B3ULL;
        h = rotl64(h, 7U) + (b << 3) + (uint64_t)(i * 13U + 1U);
    }

    h ^= (h >> 30);
    h *= 0xBF58476D1CE4E5B9ULL;
    g_cached_hwid_hash = h ^ (uint64_t)len;
    VMP_END(1);
}

/*
 * 2) Bekommt HWID per Parameter, gibt 64-Bit-Hash zurueck, schreibt nichts extern.
 *    Transformation: SplitMix/Murmur-Avalanche + Shift/XOR/Multiplikation.
 */
EXPORT_API NOINLINE uint64_t fn02_hash_hwid_param(const char *hwid, size_t len) {
    if (!hwid || len == 0) {
        return 0xDEAD0000BEEFULL;
    }

    VMP_BEGIN_VIRT(2, "fn02_hash_hwid_param");
    uint64_t acc = (uint64_t)len * 0x9E3779B97F4A7C15ULL;
    for (size_t i = 0; i < len; ++i) {
        uint64_t c = (uint8_t)hwid[i];
        uint64_t lane = (c << ((i & 7U) * 8U)) ^ (c * 0x2545F4914F6CDD1DULL);
        acc = rotl64(acc ^ lane, 11U) + 0x94D049BB133111EBULL;
    }

    acc ^= acc >> 33;
    acc *= 0xFF51AFD7ED558CCDULL;
    acc ^= acc >> 29;
    acc *= 0xC4CEB9FE1A85EC53ULL;
    acc ^= acc >> 32;
    VMP_END(2);
    return acc;
}

/*
 * 3) Holt Festplatten-/Dateisystem-Infos selbst, gibt nichts zurueck,
 *    schreibt Werte in das uebergebene DiskMetrics-Struct.
 */
EXPORT_API NOINLINE void fn03_fetch_disk_into_struct(DiskMetrics *out) {
    if (!out) {
        return;
    }

    VMP_BEGIN_MUT(3, "fn03_fetch_disk_into_struct");
    read_disk_internal(out);

    uint64_t tag = (out->total_bytes >> 12) ^ rotr64(out->free_bytes, 9U);
    tag = (tag + (out->raw_block_sectors * 6364136223846793005ULL)) ^ (out->fs_id << 17);
    out->derived_tag = tag ^ (tag >> 21);
    VMP_END(3);
}

/*
 * 4) Bekommt Disk-Infos als Parameter, gibt uint32_t zurueck, schreibt nichts extern.
 *    Transformation: Quadratische/modulare Formel + Byte-Mischen.
 */
EXPORT_API NOINLINE uint32_t fn04_mix_disk_params(uint64_t total_bytes, uint64_t free_bytes, uint64_t fs_id) {
    VMP_BEGIN_MUT(4, "fn04_mix_disk_params");
    uint64_t used = (total_bytes >= free_bytes) ? (total_bytes - free_bytes) : 0ULL;
    uint32_t hi = (uint32_t)((total_bytes >> 20) ^ (fs_id & 0xFFFFFFFFULL));
    uint32_t lo = (uint32_t)((used >> 16) ^ (fs_id >> 32));

    uint64_t poly = ((uint64_t)hi * 2654435761ULL) + ((uint64_t)lo * 2246822519ULL);
    uint32_t modv = (uint32_t)(poly % 0xFFFFFFFBULL);

    uint32_t mixed = modv ^ (hi << 13) ^ (lo >> 7);
    mixed = ((mixed & 0x00FF00FFU) << 8) | ((mixed & 0xFF00FF00U) >> 8);
    mixed = (mixed * 0x45D9F3BU) ^ (mixed >> 16);
    VMP_END(4);
    return mixed;
}

/*
 * 5) Bekommt Buffer + disk_seed als Parameter, gibt nichts zurueck,
 *    modifiziert den Buffer direkt in-place mit Bit-Rotation & XOR.
 */
EXPORT_API NOINLINE void fn05_derive_hwid_key_inplace(uint8_t *buf, size_t len, uint64_t disk_seed) {
    if (!buf || len == 0) {
        return;
    }

    VMP_BEGIN_VIRT(5, "fn05_derive_hwid_key_inplace");
    uint8_t prev = (uint8_t)(disk_seed & 0xFFU);
    for (size_t i = 0; i < len; ++i) {
        uint8_t seed_byte = (uint8_t)((disk_seed >> ((i & 7U) * 8U)) & 0xFFU);
        uint8_t cur = buf[i];
        uint8_t x = rotl8((uint8_t)(cur ^ seed_byte), (unsigned int)((i % 7U) + 1U));
        x = (uint8_t)((x + (uint8_t)(i * 37U + 13U)) ^ prev);
        buf[i] = x;
        prev = (uint8_t)(x ^ cur);
    }
    VMP_END(5);
}

/*
 * 6) Holt selbst CPU/RAM/OS/Disk-Daten, gibt double-Score zurueck.
 *    Transformation: log2, sqrt, Verhaeltnisrechnung & Popcount-Faktor.
 */
EXPORT_API NOINLINE double fn06_fetch_system_score(void) {
    VMP_BEGIN_MUT(6, "fn06_fetch_system_score");
    uint64_t cores = 1, ram_bytes = 0, page_size = 4096, rel_bits = 0;
    uint32_t model_hash = 0;
    double disk_ratio = 0.5;
    read_sys_resources_internal(&cores, &ram_bytes, &page_size, &disk_ratio, &rel_bits, &model_hash);

    double core_val = (double)cores;
    double ram_gb = (double)ram_bytes / (1024.0 * 1024.0 * 1024.0);
    unsigned int p = popcount64(rel_bits ^ cores);
    double factor = 1.0 + (double)(p % 7U) * 0.035;
    double base = log2(core_val + 1.0) * 14.5 + sqrt(ram_gb) * 9.2 + (disk_ratio * 25.0);
    double result = base * factor;
    VMP_END(6);
    return result;
}

/*
 * 7) Bekommt HWID + total_bytes per Parameter, schreibt 2 Out-Parameter
 *    (CRC32 + gefalteter 64-Bit-Wert) und gibt Statuscode (0 / -1) zurueck.
 */
EXPORT_API NOINLINE int fn07_fold_hwid_and_disk(const char *hwid, uint64_t total_bytes, uint32_t *out_crc, uint64_t *out_folded) {
    if (!hwid || !out_crc || !out_folded) {
        return -1;
    }

    VMP_BEGIN_VIRT(7, "fn07_fold_hwid_and_disk");
    uint32_t crc = 0xFFFFFFFFU;
    for (size_t i = 0; hwid[i] != '\0'; ++i) {
        crc ^= (uint8_t)hwid[i];
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }

    uint64_t tb = total_bytes;
    for (int i = 0; i < 8; ++i) {
        crc ^= (uint8_t)(tb & 0xFFU);
        tb >>= 8;
        for (int bit = 0; bit < 8; ++bit) {
            uint32_t mask = -(crc & 1U);
            crc = (crc >> 1) ^ (0xEDB88320U & mask);
        }
    }
    crc = ~crc;

    uint64_t a = (uint64_t)crc * 0x9E3779B97F4A7C15ULL;
    uint64_t b = total_bytes ^ 0xA5A55A5A3C3CC3C3ULL;
    uint64_t folded = (a ^ rotl64(b, 17U)) + ((a & b) << 1);

    *out_crc = crc;
    *out_folded = folded;
    VMP_END(7);
    return 0;
}

/*
 * 8) Holt selbst Hostname + OS/Arch-Infos, gibt nichts zurueck,
 *    schreibt ein Nibble-geswapptes & XOR-maskiertes Hex-Token in out_buf.
 */
EXPORT_API NOINLINE void fn08_fetch_and_scramble_hostinfo(char *out_buf, size_t out_cap) {
    if (!out_buf || out_cap < 4) {
        return;
    }

    VMP_BEGIN_MUT(8, "fn08_fetch_and_scramble_hostinfo");
    char host[64];
    char os_name[96];
    char arch[96];
    memset(host, 0, sizeof(host));
    memset(os_name, 0, sizeof(os_name));
    memset(arch, 0, sizeof(arch));
    read_host_pair_internal(host, sizeof(host), os_name, sizeof(os_name), arch, sizeof(arch));

    char combined[320];
    snprintf(combined, sizeof(combined), "%s|%s|%s", host, os_name, arch);

    size_t max_bytes = (out_cap - 1) / 2;
    size_t src_len = strlen(combined);
    if (src_len > 16) {
        src_len = 16;
    }
    if (src_len > max_bytes) {
        src_len = max_bytes;
    }

    static const char hex[] = "0123456789ABCDEF";
    for (size_t i = 0; i < src_len; ++i) {
        uint8_t b = (uint8_t)combined[i];
        uint8_t swapped = (uint8_t)(((b << 4) | (b >> 4)) & 0xFFU);
        uint8_t scrambled = (uint8_t)(swapped ^ (uint8_t)(0x5AU ^ (uint8_t)(i * 19U)));
        out_buf[i * 2] = hex[(scrambled >> 4) & 0x0FU];
        out_buf[i * 2 + 1] = hex[scrambled & 0x0FU];
    }
    out_buf[src_len * 2] = '\0';
    VMP_END(8);
}

/*
 * 9) Holt selbst CPU-Modell/Kerne/RAM/PageSize + nimmt salt als Parameter,
 *    gibt einen 64-Bit-Fingerprint nach 4 Feistel-Runden zurueck.
 */
EXPORT_API NOINLINE uint64_t fn09_fetch_cpu_ram_fingerprint(uint32_t salt) {
    VMP_BEGIN_VIRT(9, "fn09_fetch_cpu_ram_fingerprint");
    uint64_t cores = 1, ram_bytes = 0, page_size = 4096, rel_bits = 0;
    uint32_t model_hash = 0;
    double disk_ratio = 0.5;
    read_sys_resources_internal(&cores, &ram_bytes, &page_size, &disk_ratio, &rel_bits, &model_hash);
    uint64_t pages = (page_size > 0) ? (ram_bytes / page_size) : 1ULL;

    uint32_t left = (uint32_t)((cores << 20) ^ (page_size & 0xFFFFFU) ^ salt);
    uint32_t right = (uint32_t)((pages & 0xFFFFFFFFULL) ^ model_hash);

    for (uint32_t r = 0; r < 4; ++r) {
        uint32_t f = ((right ^ (salt + r * 0x9E3779B9U)) * 0x45D9F3BU);
        f ^= (f >> 13) | (f << 19);
        uint32_t next_left = right;
        right = left ^ f;
        left = next_left;
    }

    uint64_t combined = ((uint64_t)left << 32) | (uint64_t)right;
    uint64_t result = rotr64(combined ^ (pages * 17ULL), 5U);
    VMP_END(9);
    return result;
}

/*
 * 10) Bekommt SessionState + extra_rounds, liest zusaetzlich den internen Cache
 *     aus fn01, aktualisiert token/checksum/flags im Struct (Xorshift64* + LCG +
 *     Bit-Reversal) und gibt die Anzahl gesetzter Bits im Token zurueck.
 */
EXPORT_API NOINLINE int fn10_update_session_state(SessionState *state, uint32_t extra_rounds) {
    if (!state) {
        return -1;
    }

    VMP_BEGIN_ULTRA(10, "fn10_update_session_state");
    uint64_t x = state->hwid_hash
                 ^ g_cached_hwid_hash
                 ^ rotl64(state->disk.derived_tag, 13U)
                 ^ state->folded_pair
                 ^ rotr64(state->cpu_ram_fp, 7U);

    if (x == 0) {
        x = 0x9E3779B97F4A7C15ULL;
    }

    uint32_t rounds = (extra_rounds == 0) ? 1U : (extra_rounds > 64U ? 64U : extra_rounds);
    uint32_t lcg = state->disk_mix ^ state->hwid_crc;

    for (uint32_t i = 0; i < rounds; ++i) {
        /* Xorshift64* */
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x *= 0x2545F4914F6CDD1DULL;

        /* LCG + Bit-Reversal */
        lcg = lcg * 1664525U + 1013904223U;
        uint32_t rev = reverse_bits32(lcg ^ (uint32_t)(x >> 32));
        x ^= ((uint64_t)rev << 16) ^ (uint64_t)i;
    }

    state->session_token = x;
    state->checksum = (uint32_t)(x ^ (x >> 32)) ^ lcg;
    state->flags = 0U;
    if (g_cached_hwid_hash != 0) {
        state->flags |= 0x01U; /* HWID gecacht */
    }
    if (state->disk.total_bytes > 0) {
        state->flags |= 0x02U; /* Disk-Infos vorhanden */
    }
    if ((state->checksum & 1U) == 0U) {
        state->flags |= 0x04U; /* Gerade Checksum */
    }

    int bits = (int)popcount64(state->session_token);
    VMP_END(10);
    return bits;
}
