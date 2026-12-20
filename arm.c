/* SPDX-License-Identifier: GPL-3.0-only */
#include "patcher.h"
#include <string.h>

static unsigned width(uint16_t h) { return (h & 0xf800) >= 0xe800 ? 4 : 2; }

static int thumb_preserves(uint16_t h, uint16_t l, unsigned reg)
{
    unsigned rd = h & 7, rt = (h >> 8) & 7;
    if (h < 0x2000) return rd != reg;
    if (h < 0x4000) return (h & 0xf800) == 0x2800 || rt != reg;
    if (h < 0x4400) {
        unsigned op = (h >> 6) & 15;
        return op == 8 || op == 10 || op == 11 || rd != reg; /* TST, CMP, CMN */
    }
    if (h < 0x4700) {
        rd |= (h >> 4) & 8;
        return (h & 0xff00) == 0x4500 || (rd != 15 && rd != reg);
    }
    if (h < 0x4800) return 0;
    if (h < 0x5000) return rt != reg;
    if (h < 0x6000) return h < 0x5600 || rd != reg;
    if (h < 0x9000) return !(h & 0x800) || rd != reg;
    if (h < 0xb000) return h < 0x9800 || rt != reg;
    if ((h & 0xff00) == 0xb200 || (h & 0xff00) == 0xba00) return rd != reg;
    if ((h & 0xfe00) == 0xb400 || (h & 0xff00) == 0xb000) return reg != 13;
    unsigned listed = (h & 0xff) & (1u << reg);
    if ((h & 0xff00) == 0xbc00) return reg != 13 && !listed;
    if ((h & 0xff00) == 0xbf00) return 1;
    if ((h & 0xf000) == 0xc000) return rt != reg && (!(h & 0x800) || !listed);

    if ((h & 0xfe00) == 0xea00 || ((h & 0xf800) == 0xf000 && !(l & 0x8000)))
        return ((l >> 8) & 15) != reg;
    if ((h & 0xfe00) == 0xf800) {
        unsigned base = h & 15, dest = l >> 12;
        if (base != 15 && !(h & 0x80) && (l & 0x900) == 0x900 && base == reg) return 0;
        return !(h & 0x10) || (dest != 15 && dest != reg);
    }
    return 0;
}

static void ref_value(Image *im, uint32_t target, Ref *refs, size_t capacity,
                      size_t *count, uint32_t pc, uint32_t start, uint32_t v,
                      unsigned reg, unsigned thumb)
{
    unsigned depth;
    uint32_t original = v;
    for (depth = 0; depth <= 3; ++depth) {
        unsigned char *p;
        if (v == target) {
            size_t i;
            for (i = 0; i < *count && i < capacity; ++i)
                if (refs[i].addr == pc && refs[i].thumb == thumb && refs[i].reg == reg) return;
            if (*count < capacity) {
                Ref *r = &refs[*count];
                r->addr = pc; r->start = start; r->value = original;
                r->reg = reg; r->depth = depth; r->thumb = thumb;
            }
            ++*count;
            return;
        }
        if (!v || (v & 3) || !(p = at(im, v, 4))) return;
        v = rd32(p);
    }
}

size_t references(Image *im, uint32_t target, Ref *refs, size_t capacity)
{
    uint32_t pc, end = im->text + im->textsize;
    size_t count = 0;
    if (!target || im->textsize < 4) return 0;
    for (pc = (im->text + 3) & ~3u; pc <= end - 4; pc += 4) {
        unsigned char *p = at(im, pc, 4), *q;
        uint32_t w = rd32(p), pool, value, next;
        unsigned reg;
        if ((w & 0x0f7f0000) != 0x051f0000) continue;
        pool = (w & 0x00800000) ? pc + 8 + (w & 4095) : pc + 8 - (w & 4095);
        if (!(q = at(im, pool, 4))) continue;
        value = rd32(q); reg = (w >> 12) & 15;
        ref_value(im, target, refs, capacity, &count, pc, pc, value, reg, 0);
        for (next = pc + 4; next <= pc + 24 && next <= end - 4; next += 4) {
            uint32_t x = rd32(at(im, next, 4));
            if ((x & 0x0fffffff) == (0x008f0000 | reg << 12 | reg) ||
                (x & 0x0fffffff) == (0x0080000f | reg << 16 | reg << 12)) {
                ref_value(im, target, refs, capacity, &count, next, pc, value + next + 8, reg, 0);
                break;
            }
            if ((x & 0x0e000000) == 0x0a000000) break;
            if (((x >> 12) & 15) == reg && (x & 0x0c000000) != 0x0c000000 &&
                (x & 0x0ff00000) != 0x01500000 && (x & 0x0ff00000) != 0x03500000) break;
        }
    }
    for (pc = (im->text + 1) & ~1u; pc <= end - 4; pc += 2) {
        unsigned char *p = at(im, pc, 4), *q;
        uint16_t h = rd16(p), l = rd16(p + 2);
        uint32_t value = 0, next, origin = pc;
        unsigned reg, ready = 0;
        if ((h & 0xf800) == 0x4800) {
            uint32_t pool = ((pc + 4) & ~3u) + (h & 255) * 4;
            if (!(q = at(im, pool, 4))) continue;
            value = rd32(q); reg = (h >> 8) & 7; ready = 1;
            next = pc + 2;
        } else if ((h & 0xff7f) == 0xf85f) {
            uint32_t pool = (h & 0x80) ? ((pc + 4) & ~3u) + (l & 4095) : ((pc + 4) & ~3u) - (l & 4095);
            if (!(q = at(im, pool, 4))) continue;
            value = rd32(q); reg = l >> 12; ready = 1; next = pc + 4;
        } else if ((h & 0xfbf0) == 0xf240 && !(l & 0x8000)) {
            value = ((uint32_t)(h & 15) << 12) | ((uint32_t)(h & 0x400) << 1) |
                    ((uint32_t)(l & 0x7000) >> 4) | (l & 255);
            reg = (l >> 8) & 15; next = pc + 4;
        } else continue;
        if (ready) ref_value(im, target, refs, capacity, &count, pc, origin, value, reg, 1);
        for (; next <= pc + 40 && next <= end - 4;) {
            uint16_t a = rd16(at(im, next, 2)), b = rd16(at(im, next + 2, 2));
            if ((a & 0xfbf0) == 0xf2c0 && !(b & 0x8000) && ((b >> 8) & 15) == reg) {
                uint32_t high = ((uint32_t)(a & 15) << 12) | ((uint32_t)(a & 0x400) << 1) |
                    ((uint32_t)(b & 0x7000) >> 4) | (b & 255);
                value = (value & 65535) | high << 16;
                ref_value(im, target, refs, capacity, &count, next, origin, value, reg, 1);
            } else if ((a & 0xff00) == 0x4400 && ((a & 7) | ((a >> 4) & 8)) == reg && ((a >> 3) & 15) == 15) {
                ref_value(im, target, refs, capacity, &count, next, origin, value + next + 4, reg, 1);
                break;
            } else if (!thumb_preserves(a, b, reg)) break;
            next += width(a);
        }
    }
    return count;
}

static int is_prologue(Image *im, uint32_t pc, unsigned thumb)
{
    unsigned char *s = at(im, pc, 4);
    if (!s) return 0;
    if (thumb) return (rd16(s) & 0xff80) == 0xb580 && (rd16(s + 2) & 0xff00) == 0xaf00;
    uint32_t w = rd32(s);
    return (w & 0xffff4080) == 0xe92d4080 || w == 0xe92d4010; /* legacy push {r4, lr} */
}

uint32_t function_start(Image *im, uint32_t pc, unsigned thumb)
{
    size_t i;
    uint32_t step = thumb ? 2 : 4;
    uint32_t p, lower = pc > 8192 ? pc - 8192 : im->text;
    if (pc < im->text || pc - im->text >= im->textsize) return 0;
    if (im->nfunctions) {
        for (i = im->nfunctions; i; --i) if (im->functions[i - 1] <= pc) return im->functions[i - 1];
        return 0;
    }
    if (lower < im->text) lower = im->text;
    for (p = pc & ~(step - 1); p >= lower; p -= step) {
        if (is_prologue(im, p, thumb)) return p;
        if (p < step) break;
    }
    return 0;
}

uint32_t function_end(Image *im, uint32_t pc, unsigned thumb)
{
    size_t i;
    uint32_t start = function_start(im, pc, thumb), end = im->text + im->textsize;
    if (!start) return 0;
    for (i = 0; i < im->nfunctions; ++i) if (im->functions[i] > start) return im->functions[i];
    if (!im->nfunctions) {
        uint32_t step = thumb ? 2 : 4;
        for (uint32_t p = start + step; p < end && p - start < 16384; p += step)
            if (is_prologue(im, p, thumb)) return p;
    }
    return end;
}

int arm_branch(Image *im, uint32_t from, uint32_t to)
{
    int64_t delta = (int64_t)to - from - 8;
    unsigned char b[4];
    if ((delta & 3) || delta < -33554432 || delta > 33554428) return 0;
    wr32(b, 0xea000000 | ((uint32_t)(delta / 4) & 0xffffff));
    return add_patch(im, from, b, 4);
}

int thumb_branch(Image *im, uint32_t from, uint32_t to, size_t room)
{
    int64_t delta = (int64_t)to - from - 4;
    unsigned char b[8];
    uint32_t u, s, i1, i2;
    size_t i;
    if ((delta & 1) || delta < -16777216 || delta > 16777214 || room < 4 || room > sizeof(b) || (room & 1)) return 0;
    u = (uint32_t)delta; s = (u >> 24) & 1; i1 = (u >> 23) & 1; i2 = (u >> 22) & 1;
    wr16(b, (uint16_t)(0xf000 | s << 10 | ((u >> 12) & 1023)));
    wr16(b + 2, (uint16_t)(0x9000 | (!(i1 ^ s)) << 13 | (!(i2 ^ s)) << 11 | ((u >> 1) & 2047)));
    for (i = 4; i < room; i += 2) wr16(b + i, 0xbf00);
    return add_patch(im, from, b, room);
}
