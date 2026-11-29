/* SPDX-License-Identifier: GPL-3.0-only */
#include "patcher.h"
#include <string.h>

static unsigned twidth(uint16_t h) { return (h & 0xf800) >= 0xe800 ? 4 : 2; }
static int32_t sext(uint32_t n, unsigned bits)
{
    uint32_t sign = (uint32_t)1 << (bits - 1);
    return (int32_t)(n & (sign - 1)) - (int32_t)(n & sign);
}

static uint32_t edge(Image *im, uint32_t pc, unsigned thumb, unsigned *conditional)
{
    unsigned char *p = at(im, pc, 4);
    uint32_t w;
    uint16_t h, l;
    *conditional = 0;
    if (!p) return 0;
    w = rd32(p); h = rd16(p); l = rd16(p + 2);
    if (!thumb) {
        if ((w & 0x0f000000) != 0x0a000000 || (w >> 28) == 15) return 0;
        *conditional = (w >> 28) != 14;
        return pc + 8 + (uint32_t)(sext(w & 0xffffff, 24) * 4);
    }
    if ((h & 0xf500) == 0xb100) {
        *conditional = 1;
        return pc + 4 + ((h >> 3) & 31) * 2 + ((h >> 9) & 1) * 64;
    }
    if ((h & 0xf000) == 0xd000 && (h & 0xf00) < 0xe00) {
        *conditional = 1;
        return pc + 4 + (uint32_t)(sext(h & 255, 8) * 2);
    }
    if ((h & 0xf800) == 0xe000) return pc + 4 + (uint32_t)(sext(h & 2047, 11) * 2);
    if ((h & 0xf800) == 0xf000 && (l & 0xd000) == 0x8000) {
        uint32_t u = ((uint32_t)(h & 0x400) << 10) | ((uint32_t)(l & 0x800) << 8) |
            ((uint32_t)(l & 0x2000) << 5) | ((uint32_t)(h & 63) << 12) | ((uint32_t)(l & 2047) << 1);
        if (((h >> 6) & 15) >= 14) return 0;
        *conditional = 1;
        return pc + 4 + (uint32_t)sext(u, 21);
    }
    if ((h & 0xf800) == 0xf000 && (l & 0xd000) == 0x9000) {
        uint32_t s = (h >> 10) & 1;
        uint32_t u = s << 24 | (!(((l >> 13) & 1) ^ s)) << 23 |
            (!(((l >> 11) & 1) ^ s)) << 22 | (uint32_t)(h & 1023) << 12 | (uint32_t)(l & 2047) << 1;
        return pc + 4 + (uint32_t)sext(u, 25);
    }
    return 0;
}

static int is_call(Image *im, uint32_t pc, unsigned thumb)
{
    unsigned char *p = at(im, pc, 4);
    if (!p) return 0;
    if (!thumb) return (rd32(p) & 0x0f000000) == 0x0b000000;
    return (rd16(p) & 0xf800) == 0xf000 && (rd16(p + 2) & 0xc000) == 0xc000;
}

static unsigned client_register(Image *im, uint32_t block, uint32_t end, unsigned thumb)
{
    uint32_t pc;
    int logged = 0;
    for (pc = block; pc < end && pc - block < 112;) {
        unsigned char *p = at(im, pc, 4);
        unsigned reg = 0;
        if (!p) return 0;
        if (is_call(im, pc, thumb)) logged = 1;
        else if (logged) {
            if (!thumb && (rd32(p) & 0x0ffffff0) == 0x01a00000) reg = rd32(p) & 15;
            if (thumb && (rd16(p) & 0xff87) == 0x4600) reg = (rd16(p) >> 3) & 15;
            if (reg >= 4 && reg <= 11 && reg != 7) return reg;
        }
        pc += thumb ? twidth(rd16(p)) : 4;
    }
    return 0;
}

static uint32_t prologue(Image *im, uint32_t start, unsigned thumb, uint32_t *saved)
{
    uint32_t pc;
    *saved = 0;
    for (pc = start; pc - start < 48;) {
        unsigned char *p = at(im, pc, 4);
        uint32_t w;
        uint16_t h, l;
        unsigned n = 0;
        if (!p) return 0;
        w = rd32(p); h = rd16(p); l = rd16(p + 2);
        if (!thumb) {
            if ((w & 0xffff0000) == 0xe92d0000) { *saved |= w & 0xffff; n = 4; }
            else if ((w & 0xffff0fff) == 0xe52d0004) { *saved |= 1u << ((w >> 12) & 15); n = 4; }
            else if ((w & 0xfffff000) == 0xe24dd000 || (w & 0xfffff000) == 0xe28d7000) n = 4;
        } else {
            if ((h & 0xfe00) == 0xb400) { *saved |= (h & 255) | ((h & 256) ? 1u << 14 : 0); n = 2; }
            else if (h == 0xe92d) { *saved |= l; n = 4; }
            else if ((h & 0xff80) == 0xb080 || (h & 0xff00) == 0xaf00) n = 2;
            else if ((h == 0xf1ad || h == 0xf5ad) && ((l >> 8) & 15) == 13) n = 4;
            else if (h == 0xf84d && (l & 0xfff) == 0xd04) { *saved |= 1u << (l >> 12); n = 4; }
        }
        if (!n) return pc;
        pc += n;
    }
    return 0;
}

static size_t anchor_refs(Image *im, const char *str, Ref *out)
{
    uint32_t c = cstring(im, str);
    size_t i, j, n = 0;
    if (!c) return 0;
    for (i = 0; i < im->nsections; ++i) {
        Section *s = &im->sections[i];
        if (strcmp(s->name, "__cfstring")) continue;
        for (j = 0; j + 16 <= s->size; j += 16) {
            unsigned char *p = im->data + s->offset + j;
            if (rd32(p + 8) == c && rd32(p + 12) == strlen(str)) {
                size_t k = references(im, s->addr + (uint32_t)j, out + n, MAX_REFS - n);
                if (k > MAX_REFS - n) return MAX_REFS + 1;
                n += k;
            }
        }
    }
    if (!n) n = references(im, c, out, MAX_REFS);
    return n;
}

int patch_native(Image *im)
{
    static const char *const anchors[] = {
        "Short circuiting activation state to Activated.",
        "Shortcircuiting activation state to Activated."
    };
    Ref refs[MAX_REFS];
    size_t n = 0, i, a;
    uint32_t chosen_start = 0, chosen_block = 0, chosen_hook = 0, chosen_saved = 0;
    unsigned chosen_thumb = 0, chosen_client = 0;
    verbose_log(im, "%s: Finding native activation shortcut...\n", __func__);
    for (a = 0; a < sizeof(anchors) / sizeof(anchors[0]); ++a) {
        n = anchor_refs(im, anchors[a], refs);
        if (n) break;
    }
    if (!n) {
        verbose_log(im, "%s: No native shortcut references found, trying publication helpers\n", __func__);
        return 0;
    }
    verbose_log(im, "%s: Found %zu shortcut anchor reference%s\n", __func__, n, n == 1 ? "" : "s");
    if (n > MAX_REFS) goto bad;
    for (i = 0; i < n; ++i) {
        Ref *r = &refs[i];
        uint32_t start, end, pc, block = 0, hook, saved;
        unsigned client;
        if (r->depth) continue;
        start = function_start(im, r->addr, r->thumb);
        end = function_end(im, r->addr, r->thumb);
        if (!start || !end || r->start < start || r->start - start > 4096) continue;
        for (pc = start; pc < r->addr;) {
            unsigned conditional;
            uint32_t target = edge(im, pc, r->thumb, &conditional);
            unsigned size = r->thumb ? twidth(rd16(at(im, pc, 2))) : 4;
            if (target && target >= r->start - (r->start - start < 40 ? r->start - start : 40) &&
                target <= r->start && target > block) block = target;
            if (target && conditional && pc + size <= r->start && r->start - (pc + size) <= 40 &&
                target > r->addr && pc + size > block) block = pc + size;
            pc += size;
        }
        if (!block || !(client = client_register(im, block, end, r->thumb))) continue;
        hook = prologue(im, start, r->thumb, &saved);
        if (!hook || hook >= block || block - hook < 64 || !(saved & (1u << client)) || !(saved & (1u << 14))) continue;
        if (chosen_start && (chosen_start != start || chosen_block != block || chosen_client != client || chosen_thumb != r->thumb)) goto bad;
        chosen_start = start; chosen_block = block; chosen_hook = hook; chosen_saved = saved;
        chosen_client = client; chosen_thumb = r->thumb;
    }
    if (!chosen_start) goto bad;
    report_location(im, __func__, "activation function", chosen_start);
    report_location(im, __func__, "native activation shortcut", chosen_block);
    report_location(im, __func__, "entry hook", chosen_hook);
    verbose_log(im, "%s: Preserving %s prologue and client register r%u\n", __func__,
           chosen_thumb ? "Thumb" : "ARM", chosen_client);
    verbose_log(im, "%s: Preparing entry branch to the native shortcut...\n", __func__);
    {
        unsigned char bytes[96];
        size_t len = 0;
        unsigned reg;
        uint32_t from, u, pc;
        int64_t delta;
        for (reg = 4; reg <= 11; ++reg) {
            if (reg == 7 || !(chosen_saved & (1u << reg))) continue;
            if (!chosen_thumb) { wr32(bytes + len, 0xe3a00000 | reg << 12); len += 4; }
            else if (reg < 8) { wr16(bytes + len, (uint16_t)(0x2000 | reg << 8)); len += 2; }
            else { wr16(bytes + len, 0xf240); wr16(bytes + len + 2, (uint16_t)(reg << 8)); len += 4; }
        }
        if (!chosen_thumb) {
            wr32(bytes + len, 0xe1a00000 | chosen_client << 12); len += 4;
            delta = (int64_t)chosen_block - chosen_hook - (int64_t)len - 8;
            if ((delta & 3) || delta < -33554432 || delta > 33554428) goto bad;
            wr32(bytes + len, 0xea000000 | ((uint32_t)(delta / 4) & 0xffffff)); len += 4;
        } else {
            wr16(bytes + len, (uint16_t)(0x4600 | (chosen_client & 7) | (chosen_client & 8) << 4)); len += 2;
            from = chosen_hook + (uint32_t)len;
            delta = (int64_t)chosen_block - from - 4;
            if ((delta & 1) || delta < -16777216 || delta > 16777214) goto bad;
            u = (uint32_t)delta;
            wr16(bytes + len, (uint16_t)(0xf000 | ((u >> 24) & 1) << 10 | ((u >> 12) & 1023)));
            wr16(bytes + len + 2, (uint16_t)(0x9000 | (!(((u >> 23) ^ (u >> 24)) & 1)) << 13 |
                (!(((u >> 22) ^ (u >> 24)) & 1)) << 11 | ((u >> 1) & 2047))); len += 4;
            /* Consume whole original Thumb instructions. */
            for (pc = chosen_hook; pc < chosen_hook + len;) {
                unsigned size = twidth(rd16(at(im, pc, 2)));
                pc += size;
                if (pc > chosen_hook + len) { wr16(bytes + len, 0xbf00); len += 2; }
            }
        }
        if (len > chosen_block - chosen_hook || !add_patch(im, chosen_hook, bytes, len)) goto bad;
        verbose_log(im, "%s: Entry patch verified, %zu bytes\n", __func__, len);
    }
    im->activation = chosen_start;
    im->activation_name = "native";
    return 1;
bad:
    im->error = "Could not identify a unique native activation path";
    return -1;
}
