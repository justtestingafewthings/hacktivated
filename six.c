/* SPDX-License-Identifier: GPL-3.0-only */
#include "patcher.h"

#include <string.h>

typedef struct {
    uint32_t words[128], values[32];
    unsigned fixups[32], regs[32], count, literals;
    int failed;
} SixStub;

static unsigned width(uint16_t h) { return (h & 0xf800) >= 0xe800 ? 4 : 2; }

static uint32_t constant_string(Image *im, const char *text)
{
    size_t length = strlen(text);
    for (size_t i = 0; i < im->nsections; i++) {
        Section *s = &im->sections[i];
        if (strcmp(s->name, "__cfstring")) continue;
        for (uint32_t off = 0; off <= s->size && s->size - off >= 16; off += 16) {
            unsigned char *p = at(im, s->addr + off, 16), *q;
            if (!p || rd32(p + 12) != length) continue;
            q = at(im, rd32(p + 8), length + 1);
            if (q && !memcmp(q, text, length + 1)) return s->addr + off;
        }
    }
    return 0;
}

static uint32_t named_function(Image *im, const char *text)
{
    uint32_t str = constant_string(im, text), found = 0;
    Ref refs[MAX_REFS];
    if (!str) str = cstring(im, text);
    if (!str) return 0;
    size_t n = references(im, str, refs, MAX_REFS);
    if (n > MAX_REFS) return 0;
    for (size_t i = 0; i < n; i++) {
        if (!refs[i].thumb || refs[i].depth) continue;
        uint32_t f = function_start(im, refs[i].addr, 1);
        if (!f || (found && f != found)) return 0;
        found = f;
    }
    return found;
}

static uint32_t call_target(Image *im, uint32_t pc)
{
    unsigned char *p = at(im, pc, 4);
    if (!p) return 0;
    uint16_t h = rd16(p), l = rd16(p + 2);
    if ((h & 0xf800) != 0xf000 || (l & 0xd000) != 0xd000) return 0;
    uint32_t s = (h >> 10) & 1;
    uint32_t u = s << 24 | (!(((l >> 13) & 1) ^ s)) << 23 |
        (!(((l >> 11) & 1) ^ s)) << 22 | (uint32_t)(h & 1023) << 12 |
        (uint32_t)(l & 2047) << 1;
    int32_t delta = (int32_t)(u & 0xffffff) - (int32_t)(u & 0x1000000);
    uint32_t target = pc + 4 + (uint32_t)delta;
    return target >= im->text && target - im->text < im->textsize ? target : 0;
}

static uint32_t next_call(Image *im, uint32_t pc, uint32_t end, uint32_t *where)
{
    uint32_t limit = end - pc > 48 ? pc + 48 : end;
    while (pc < limit) {
        unsigned char *p = at(im, pc, 4);
        if (!p) return 0;
        uint32_t target = call_target(im, pc);
        if (target) { if (where) *where = pc; return target; }
        pc += width(rd16(p));
    }
    return 0;
}

static int calls(Image *im, uint32_t start, uint32_t end, uint32_t target)
{
    for (uint32_t pc = start; pc + 4 <= end; pc += 2)
        if (call_target(im, pc) == target) return 1;
    return 0;
}

static uint32_t imported_pointer(Image *im, const char *name)
{
    uint32_t symoff = 0, nsym = 0, stroff = 0, strsize = 0, indoff = 0, nind = 0;
    size_t pos = 28;
    for (uint32_t i = 0; i < rd32(im->data + 16); i++) {
        unsigned char *p = im->data + pos;
        uint32_t cmd = rd32(p), len = rd32(p + 4);
        if (cmd == 2 && len >= 24) {
            symoff = rd32(p + 8); nsym = rd32(p + 12);
            stroff = rd32(p + 16); strsize = rd32(p + 20);
        } else if (cmd == 11 && len >= 80) {
            indoff = rd32(p + 56); nind = rd32(p + 60);
        }
        pos += len;
    }
    if (!nsym || !nind || symoff > im->size || nsym > (im->size - symoff) / 12 ||
        stroff > im->size || strsize > im->size - stroff || indoff > im->size ||
        nind > (im->size - indoff) / 4) return 0;
    uint32_t found = 0;
    pos = 28;
    for (uint32_t i = 0; i < rd32(im->data + 16); i++) {
        unsigned char *p = im->data + pos;
        uint32_t len = rd32(p + 4);
        if (rd32(p) == 1) {
            uint32_t count = rd32(p + 48);
            for (uint32_t j = 0; j < count; j++) {
                unsigned char *q = p + 56 + j * 68;
                unsigned type = rd32(q + 56) & 255;
                uint32_t va = rd32(q + 32), size = rd32(q + 36), first = rd32(q + 60);
                if (type != 6 && type != 7) continue;
                if ((size & 3) || first > nind || size / 4 > nind - first) return 0;
                for (uint32_t k = 0; k < size / 4; k++) {
                    uint32_t index = rd32(im->data + indoff + (size_t)(first + k) * 4);
                    if (index & 0xc0000000u) continue;
                    if (index >= nsym) return 0;
                    unsigned char *n = im->data + symoff + (size_t)index * 12;
                    uint32_t off = rd32(n);
                    if (off >= strsize || !memchr(im->data + stroff + off, 0, strsize - off)) return 0;
                    if (!strcmp((char *)im->data + stroff + off, name)) {
                        if (found && found != va + k * 4) return 0;
                        found = va + k * 4;
                    }
                }
            }
        }
        pos += len;
    }
    return found && at(im, found, 4) ? found : 0;
}

static void emit(SixStub *s, uint32_t word)
{
    if (s->count >= 128) s->failed = 1;
    else s->words[s->count++] = word;
}

static void literal(SixStub *s, unsigned reg, uint32_t value, int relocate)
{
    if (s->literals >= 32) { s->failed = 1; return; }
    unsigned i = s->literals++;
    s->values[i] = value; s->regs[i] = reg; s->fixups[i] = s->count;
    emit(s, 0);
    if (relocate) emit(s, 0xe0850000u | reg << 12 | reg);
}

static void invoke(SixStub *s, uint32_t target)
{
    literal(s, 12, target | 1u, 1);
    emit(s, 0xe12fff3cu);
}

static void value(SixStub *s, uint32_t setter, uint32_t domain,
                  uint32_t key, uint32_t item, int indirect)
{
    emit(s, 0xe1a00004u);
    if (domain) literal(s, 1, domain, 1);
    else emit(s, 0xe3a01000u);
    literal(s, 2, key, 1);
    literal(s, 3, item, 1);
    if (indirect) { emit(s, 0xe5933000u); emit(s, 0xe5933000u); }
    invoke(s, setter);
}

int patch_six(Image *im)
{
    verbose_log(im, "%s: Finding iOS 6 activation publication path...\n", __func__);
    if (im->minos < 0x60000 || im->minos >= 0x70000 || !im->nfunctions ||
        !constant_string(im, "ShouldHactivate") ||
        cstring(im, "Short circuiting activation state to Activated.") ||
        cstring(im, "Shortcircuiting activation state to Activated.")) {
        verbose_log(im, "%s: Image does not match the iOS 6 publication layout\n", __func__);
        return 0;
    }
    uint32_t state = named_function(im, "Setting the activation state to Activated");
    uint32_t end = state ? function_end(im, state, 1) : 0;
    if (!state || end <= state || end - state > 16384) {
        verbose_log(im, "%s: No usable activation function found\n", __func__);
        return 0;
    }
    report_location(im, __func__, "activation function", state);
    verbose_log(im, "%s: Finding activation constants, imports and mutex helpers...\n", __func__);
    uint32_t lock = named_function(im, "Could not lock the activation mutex: %d");
    uint32_t unlock = named_function(im, "Could not unlock the activation mutex: %d");
    uint32_t cache = constant_string(im, "com.apple.mobile.lockdown_cache");
    uint32_t key = constant_string(im, "ActivationState");
    uint32_t activated = constant_string(im, "Activated");
    uint32_t ack = constant_string(im, "ActivationStateAcknowledged");
    uint32_t brick = constant_string(im, "BrickState");
    uint32_t yes = imported_pointer(im, "_kCFBooleanTrue");
    uint32_t no = imported_pointer(im, "_kCFBooleanFalse");
    if (!lock || !unlock || lock == unlock || !cache || !key || !activated || !ack || !brick ||
        !yes || !no || !calls(im, state, end, lock) || !calls(im, state, end, unlock)) goto bad;
    report_location(im, __func__, "ActivationState constant", key);
    report_location(im, __func__, "Activated constant", activated);
    report_location(im, __func__, "activation cache domain", cache);
    report_location(im, __func__, "activation mutex lock", lock);
    report_location(im, __func__, "activation mutex unlock", unlock);
    verbose_log(im, "%s: Finding value setter and activation flags helper...\n", __func__);
    Ref refs[MAX_REFS];
    size_t n = references(im, cache, refs, MAX_REFS);
    uint32_t setter = 0, flags = 0, cachepc = 0;
    if (n > MAX_REFS) goto bad;
    for (size_t i = 0; i < n; i++) {
        Ref *r = &refs[i];
        if (!r->thumb || r->depth || r->reg != 1 || r->addr < state || r->addr >= end) continue;
        uint32_t pc, candidate = next_call(im, r->addr + 2, end, &pc);
        if (!candidate || (setter && setter != candidate)) goto bad;
        if (!setter) {
            setter = candidate; cachepc = pc;
            uint32_t after;
            flags = next_call(im, pc + 4, end, &after);
            if (!flags || flags == setter || next_call(im, after + 4, end, NULL) != setter) goto bad;
            int one = 0;
            for (uint32_t a = pc + 4; a < after; a += 2)
                if (rd16(at(im, a, 2)) == 0x2301) one = 1;
            if (!one) goto bad;
        }
    }
    if (!setter || setter == lock || setter == unlock || flags == lock || flags == unlock) goto bad;
    uint32_t helpers[] = {setter, flags, lock, unlock};
    for (size_t i = 0; i < sizeof(helpers) / sizeof(helpers[0]); i++)
        if (helpers[i] >= state && helpers[i] < end) goto bad;
    report_location(im, __func__, "value setter", setter);
    report_location(im, __func__, "activation flags helper", flags);
    report_location(im, __func__, "ActivationStateAcknowledged constant", ack);
    report_location(im, __func__, "BrickState constant", brick);
    report_location(im, __func__, "kCFBooleanTrue import pointer", yes);
    report_location(im, __func__, "kCFBooleanFalse import pointer", no);
    verbose_log(im, "%s: Preparing position-independent ARM publication stub...\n", __func__);

    SixStub s;
    memset(&s, 0, sizeof(s));
    uint32_t base = (state + 7) & ~3u;
    emit(&s, 0xe92d4070u); /* Preserve the client, slide, and stack alignment. */
    emit(&s, 0xe1a04000u);
    emit(&s, 0xe1a0500fu);
    literal(&s, 6, base + 16, 0);
    emit(&s, 0xe0455006u);
    emit(&s, 0xe1a00004u); emit(&s, 0xe3a01001u); invoke(&s, lock);
    value(&s, setter, cache, key, activated, 0);
    emit(&s, 0xe1a00004u); emit(&s, 0xe3a01000u);
    literal(&s, 2, key, 1); emit(&s, 0xe3a03001u); invoke(&s, flags);
    /* The ark's registered observers post activation and brick notifications. */
    value(&s, setter, 0, key, activated, 0);
    value(&s, setter, 0, ack, yes, 1);
    value(&s, setter, 0, brick, no, 1);
    emit(&s, 0xe1a00004u); emit(&s, 0xe3a01001u); invoke(&s, unlock);
    emit(&s, 0xe3a00000u); emit(&s, 0xe8bd8070u);
    unsigned code = s.count;
    for (unsigned i = 0; i < s.literals; i++) {
        uint32_t distance = (code + i - s.fixups[i]) * 4 - 8;
        if (distance > 4095 || s.count >= 128) goto bad;
        s.words[s.fixups[i]] = 0xe59f0000u | s.regs[i] << 12 | distance;
        s.words[s.count++] = s.values[i];
    }
    unsigned char bytes[512];
    size_t prefix = base - state, length = prefix + s.count * 4;
    if (s.failed || length > sizeof(bytes) || length > end - state ||
        (uint64_t)state + length > cachepc || !at(im, state, length)) goto bad;
    for (size_t i = 0; i < prefix; i += 2) wr16(bytes + i, 0xbf00);
    wr16(bytes + prefix - 4, 0x4778);
    for (unsigned i = 0; i < s.count; i++) wr32(bytes + prefix + i * 4, s.words[i]);
    unsigned char *original = at(im, state, length);
    if (memcmp(original, bytes, length) &&
        (rd16(original) != 0xb5f0 || rd16(original + 2) != 0xaf03 ||
         rd32(original + 4) != 0x0d00e92du)) goto bad;
    if (!add_patch(im, state, bytes, length)) goto bad;
    verbose_log(im, "%s: Publication stub verified, %zu bytes, %u literals\n", __func__, length, s.literals);
    im->activation = state;
    im->activation_name = "iOS 6";
    return 1;
bad:
    im->error = "Could not identify the iOS 6.0 activation publication path";
    return -1;
}
