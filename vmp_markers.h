#ifndef VMP_MARKERS_H
#define VMP_MARKERS_H

/*
 * Optionale VMProtect-SDK-Marker.
 *
 * - Standard-Build (ohne USE_VMP_SDK): alle Marker sind No-Ops.
 * - SDK-Build (-DUSE_VMP_SDK):
 *     VMP_TARGET_FN = 1..10 -> genau eine Funktion markieren (passt zur Demo)
 *     VMP_TARGET_FN = 0     -> alle 10 Funktionen markieren
 *     VMP_MARKER_STYLE = 0 (explicit, Default) -> BeginMutation/Virtualization/Ultra + End
 *     VMP_MARKER_STYLE = 1 (generic)           -> VMProtectBegin(name) + End
 *     VMP_MARKER_STYLE = 2 (function)          -> VMProtectFunction() (End = No-Op; auf MinGW-PE nur fuer Exporte)
 */
#ifdef USE_VMP_SDK
#ifndef __cplusplus
#include <stdbool.h>
#endif
#include "VMProtectSDK.h"

#ifndef VMP_TARGET_FN
#define VMP_TARGET_FN 7
#endif

#define VMP_MARKER_STYLE_EXPLICIT 0
#define VMP_MARKER_STYLE_GENERIC  1
#define VMP_MARKER_STYLE_FUNCTION 2

#ifndef VMP_MARKER_STYLE
#define VMP_MARKER_STYLE VMP_MARKER_STYLE_EXPLICIT
#endif

#define VMP_FN_ENABLED(id) ((VMP_TARGET_FN) == 0 || (VMP_TARGET_FN) == (id))

/*
 * Absicherung gegen symbolische/undefinierte Werte wie -DVMP_MARKER_STYLE=generic
 * (im C-Praeprozessor wuerde 'generic' sonst still zu 0 == explicit ausgewertet).
 */
#define VMP_STYLE_CHECK_0 1
#define VMP_STYLE_CHECK_1 1
#define VMP_STYLE_CHECK_2 1
#define VMP_STYLE_CAT2(a, b) a##b
#define VMP_STYLE_CAT(a, b)  VMP_STYLE_CAT2(a, b)

#if !VMP_STYLE_CAT(VMP_STYLE_CHECK_, VMP_MARKER_STYLE)
#error "Ungueltiger VMP_MARKER_STYLE (erlaubt: 0=explicit, 1=generic, 2=function oder VMP_MARKER_STYLE_*)"
#endif

#if (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_EXPLICIT

#define VMP_BEGIN_MUT(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectBeginMutation(name); } while (0)

#define VMP_BEGIN_VIRT(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectBeginVirtualization(name); } while (0)

#define VMP_BEGIN_ULTRA(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectBeginUltra(name); } while (0)

#define VMP_END(id) \
    do { if (VMP_FN_ENABLED(id)) VMProtectEnd(); } while (0)

#elif (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_GENERIC

#define VMP_BEGIN_MUT(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)

#define VMP_BEGIN_VIRT(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)

#define VMP_BEGIN_ULTRA(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectBegin(name); } while (0)

#define VMP_END(id) \
    do { if (VMP_FN_ENABLED(id)) VMProtectEnd(); } while (0)

#elif (VMP_MARKER_STYLE) == VMP_MARKER_STYLE_FUNCTION

/*
 * Hinweis: In sys_ops.c stehen VMP_BEGIN_* teils hinter einem NULL-Guard;
 * VMProtect loest bei VMProtectFunction() dennoch den Start der umgebenden
 * exportierten Funktion auf.
 */
#define VMP_BEGIN_MUT(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)

#define VMP_BEGIN_VIRT(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)

#define VMP_BEGIN_ULTRA(id, name) \
    do { if (VMP_FN_ENABLED(id)) VMProtectFunction(); } while (0)

#define VMP_END(id) ((void)0)

#else
#error "Ungueltiger VMP_MARKER_STYLE (erlaubt: 0=explicit, 1=generic, 2=function)"
#endif /* VMP_MARKER_STYLE */

#else

#define VMP_BEGIN_MUT(id, name)   ((void)0)
#define VMP_BEGIN_VIRT(id, name)  ((void)0)
#define VMP_BEGIN_ULTRA(id, name) ((void)0)
#define VMP_END(id)               ((void)0)

#endif /* USE_VMP_SDK */

#endif /* VMP_MARKERS_H */
