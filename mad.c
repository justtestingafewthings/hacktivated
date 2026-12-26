/* SPDX-License-Identifier: GPL-3.0-only */
#include "patcher.h"

#include <string.h>

/* Patch the accessors, not the calls: CommCenter's reactivation path reads should_hactivate too. */

/* A guard slot holds the original bl to a getter, or the movs/nop replacing it. */
static int guard_slot(Image *im, uint32_t pc, const unsigned char *patched)
{
    unsigned char *p = at(im, pc, 4);
    if (!p) return 0;
    if ((rd16(p) & 0xf800) == 0xf000 && (rd16(p + 2) & 0xc000) == 0xc000) return 1;
    return !memcmp(p, patched, 4);
}

/* Target of the Thumb BL/BLX at pc, or 0 if pc holds neither. */
static uint32_t bl_target(Image *im, uint32_t pc)
{
    unsigned char *p = at(im, pc, 4);
    uint16_t h1, h2;
    uint32_t s, imm10, j1, j2, imm11, i1, i2, target;
    int32_t off;
    if (!p) return 0;
    h1 = rd16(p); h2 = rd16(p + 2);
    if ((h1 & 0xf800) != 0xf000 || (h2 & 0xc000) != 0xc000) return 0;
    s = (h1 >> 10) & 1; imm10 = h1 & 0x3ff;
    j1 = (h2 >> 13) & 1; j2 = (h2 >> 11) & 1; imm11 = h2 & 0x7ff;
    i1 = 1 - (j1 ^ s); i2 = 1 - (j2 ^ s);
    off = (int32_t)((s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1));
    if (off & (1 << 24)) off -= (1 << 25);
    target = pc + 4 + (uint32_t)off;
    if (!(h2 & 0x1000)) target &= ~3u;   /* BLX (bit12 clear): ARM target, 4-aligned */
    return target;
}

static int is_beq(Image *im, uint32_t pc)
{
    unsigned char *p = at(im, pc, 4);
    if (!p) return 0;
    if ((rd16(p) & 0xff00) == 0xd000) return 1;                 /* beq (T1)  */
    return (rd16(p) & 0xfbf0) == 0xf000 && (rd16(p + 2) & 0xd000) == 0x8000; /* beq.w (T3, cond eq) */
}

/* iOS 8: reactivation ignores should_hactivate, so also neuter requestReactivation (the only handle_deactivate caller passing delete_AR=0). */
static int patch_mad_ios8(Image *im)
{
    static const char *anchor = "Short circuiting activation state to Activated.";
    static const unsigned char ret_yes[4] = { 0x01, 0x20, 0x70, 0x47 }; /* movs r0,#1 ; bx lr */
    static const unsigned char bx_lr[2] = { 0x70, 0x47 };               /* bx lr */
    Ref refs[MAX_REFS];
    uint32_t c, start = 0, end, scan, string = 0, sh = 0, hd = 0, rr = 0, tend;
    size_t n, i;
    verbose_log(im, "%s: Finding iOS 8 mobactivationd hactivation short-circuit...\n", __func__);
    c = cstring(im, anchor);
    if (!c) c = cfstring(im, anchor);
    if (!c) {
        verbose_log(im, "%s: Image does not match the iOS 8 mobactivationd layout\n", __func__);
        return 0;
    }
    n = references(im, c, refs, MAX_REFS);
    if (!n || n > MAX_REFS) goto defer;
    for (i = 0; i < n; i++) {
        uint32_t fs;
        if (refs[i].depth) continue;
        fs = function_start(im, refs[i].addr, 1);
        if (!fs) continue;
        if (start && start != fs) goto defer;
        start = fs; string = refs[i].addr;
    }
    if (!start) goto defer;
    end = function_end(im, start, 1);
    if (!end || end <= start || string <= start || string > end) goto defer;
    report_location(im, __func__, "dealwith_activation", start);
    report_location(im, __func__, "hactivation short-circuit log", string);
    for (scan = start + 2; scan + 8 <= string; scan += 2) {          /* bl <sh> ; cmp r0,#1 ; bne */
        unsigned char *p = at(im, scan, 8);
        uint32_t t;
        if (!p) continue;
        if ((rd16(p) & 0xf800) != 0xf000 || (rd16(p + 2) & 0xc000) != 0xc000) continue;
        if (rd16(p + 4) != 0x2801) continue;                         /* cmp r0,#1 */
        if ((rd16(p + 6) & 0xff00) != 0xd100) continue;              /* bne (T1)  */
        t = bl_target(im, scan);
        if (!t) continue;
        if (sh && sh != t) goto defer;
        sh = t;
    }
    if (!sh) goto defer;
    report_location(im, __func__, "should_hactivate accessor", sh);
    c = cstring(im, "handle_deactivate");
    if (!c) goto bad;
    n = references(im, c, refs, MAX_REFS);
    if (!n || n > MAX_REFS) goto bad;
    for (i = 0; i < n; i++) {
        uint32_t fs;
        if (refs[i].depth) continue;
        fs = function_start(im, refs[i].addr, 1);
        if (!fs) continue;
        if (hd && hd != fs) goto bad;
        hd = fs;
    }
    if (!hd) goto bad;
    report_location(im, __func__, "handle_deactivate", hd);
    tend = im->text + im->textsize;
    for (scan = im->text; scan + 6 <= tend; scan += 2) {             /* movs r1,#0 ; bl handle_deactivate */
        unsigned char *p = at(im, scan, 6);
        uint32_t fs;
        if (!p) continue;
        if (rd16(p) != 0x2100) continue;                             /* movs r1,#0 */
        if ((rd16(p + 2) & 0xf800) != 0xf000 || (rd16(p + 4) & 0xc000) != 0xc000) continue;
        if (bl_target(im, scan + 2) != hd) continue;
        fs = function_start(im, scan, 1);
        if (!fs) continue;
        if (rr && rr != fs) goto bad;
        rr = fs;
    }
    if (!rr) goto bad;
    report_location(im, __func__, "requestReactivation", rr);
    verbose_log(im, "%s: Forcing should_hactivate->1 at its accessor and neutering requestReactivation...\n", __func__);
    if (!add_patch(im, sh, ret_yes, sizeof(ret_yes)) ||
        !add_patch(im, rr, bx_lr, sizeof(bx_lr))) goto bad;
    im->activation = start;
    im->activation_name = "mobactivationd";
    return 1;
bad:
    im->error = "Could not identify the iOS 8 mobactivationd hactivation short-circuit";
    return -1;
defer:
    verbose_log(im, "%s: Not the iOS 8 mobactivationd layout, deferring to other strategies\n", __func__);
    return 0;
}

int patch_mad(Image *im)
{
    static const char *anchor =
        "Hactivation is enabled, short circuiting activation state to Activated.";
    static const unsigned char yes[4] = { 0x01, 0x20, 0x00, 0xbf }; /* movs r0,#1 ; nop */
    static const unsigned char no[4]  = { 0x00, 0x20, 0x00, 0xbf }; /* movs r0,#0 ; nop */
    static const unsigned char ret_yes[4] = { 0x01, 0x20, 0x70, 0x47 }; /* movs r0,#1 ; bx lr */
    static const unsigned char ret_no[4]  = { 0x00, 0x20, 0x70, 0x47 }; /* movs r0,#0 ; bx lr */
    Ref refs[MAX_REFS];
    uint32_t c, start = 0, end, scan, string = 0, hactivate = 0, machine = 0, sh = 0, mh = 0;
    size_t n, i;
    verbose_log(im, "%s: Finding mobileactivationd hactivation short-circuit...\n", __func__);
    c = cfstring(im, anchor);
    if (!c) c = cstring(im, anchor);
    if (!c) {
        verbose_log(im, "%s: Image does not match the iOS 9-10 mobileactivationd layout\n", __func__);
        return patch_mad_ios8(im);
    }
    n = references(im, c, refs, MAX_REFS);
    if (!n || n > MAX_REFS) goto bad;
    for (i = 0; i < n; i++) {
        uint32_t fs;
        if (refs[i].depth) continue;
        fs = function_start(im, refs[i].addr, 1);
        if (!fs) continue;
        if (start && start != fs) goto bad;
        start = fs; string = refs[i].addr;
    }
    if (!start) goto bad;
    end = function_end(im, start, 1);
    if (!end || end <= start || string <= start || string > end) goto bad;
    report_location(im, __func__, "dealwith_activation", start);
    report_location(im, __func__, "hactivation short-circuit log", string);
    for (scan = start + 4; scan + 12 <= string; scan += 2) {
        unsigned char *p = at(im, scan, 10);
        if (!p) continue;
        if (rd16(p) != 0x2801) continue;              /* cmp r0,#1 */
        if ((rd16(p + 2) & 0xff00) != 0xd100) continue; /* bne     */
        if (rd16(p + 8) != 0x2800) continue;          /* cmp r0,#0 */
        if (!is_beq(im, scan + 10)) continue;
        if (!guard_slot(im, scan - 4, yes) || !guard_slot(im, scan + 4, no)) continue;
        if (hactivate) goto bad;
        hactivate = scan - 4;
        machine = scan + 4;
    }
    if (!hactivate) goto bad;
    sh = bl_target(im, hactivate);
    mh = bl_target(im, machine);
    if (!sh || !mh || sh == mh) goto bad;
    report_location(im, __func__, "should_hactivate guard", hactivate);
    report_location(im, __func__, "machine_hack guard", machine);
    report_location(im, __func__, "should_hactivate accessor", sh);
    report_location(im, __func__, "machine_hack accessor", mh);
    verbose_log(im, "%s: Forcing should_hactivate->1 and machine_hack->0 at their accessors (every call site)...\n", __func__);
    if (!add_patch(im, sh, ret_yes, sizeof(ret_yes)) ||
        !add_patch(im, mh, ret_no, sizeof(ret_no))) goto bad;
    im->activation = start;
    im->activation_name = "mobileactivationd";
    return 1;
bad:
    im->error = "Could not identify the mobileactivationd hactivation short-circuit";
    return -1;
}
