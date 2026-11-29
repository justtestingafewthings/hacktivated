/* SPDX-License-Identifier: GPL-3.0-only */
#include "patcher.h"

#include <limits.h>
#include <string.h>

typedef struct {
    Image *im;
    uint32_t base, words[128], literals[32];
    unsigned nwords, nliterals, fixups[32], regs[32];
    int failed;
} Stub;

static int executable(Image *im, uint32_t addr)
{
    for (size_t i = 0; i < im->nsections; i++) {
        Section *s = &im->sections[i];
        if ((s->flags & 0x80000400u) && addr >= s->addr &&
            (uint64_t)addr + 4 <= (uint64_t)s->addr + s->size) return 1;
    }
    return 0;
}

static uint32_t branch_call(Image *im, uint32_t pc)
{
    unsigned char *p = at(im, pc, 4);
    if (!p) return 0;
    uint32_t op = rd32(p);
    if ((op & 0xff000000u) != 0xeb000000u) return 0;
    int32_t delta = (int32_t)(op << 8) >> 6;
    uint32_t target = pc + 8 + (uint32_t)delta;
    return executable(im, target) ? target : 0;
}

static uint32_t next_call(Image *im, uint32_t pc, uint32_t end,
                          unsigned distance, uint32_t *where)
{
    for (unsigned i = 0; i < distance && pc < end; i++, pc += 4) {
        uint32_t target = branch_call(im, pc);
        if (target) {
            if (where) *where = pc;
            return target;
        }
    }
    return 0;
}

static uint32_t unique_function(Image *im, const char *message)
{
    uint32_t str = cstring(im, message), found = 0;
    Ref refs[MAX_REFS];
    if (!str) return 0;
    size_t count = references(im, str, refs, MAX_REFS);
    if (count > MAX_REFS) return 0;
    for (size_t i = 0; i < count; i++) {
        if (refs[i].thumb || refs[i].depth) continue;
        uint32_t f = function_start(im, refs[i].addr, 0);
        if (!f) continue;
        if (found && found != f) return 0;
        found = f;
    }
    return found;
}

static size_t constant_strings(Image *im, const char *text, uint32_t *values, size_t capacity)
{
    size_t length = strlen(text), count = 0;
    for (size_t i = 0; i < im->nsections; i++) {
        Section *section = &im->sections[i];
        if (strcmp(section->name, "__cfstring")) continue;
        for (uint32_t offset = 0; offset <= section->size && section->size - offset >= 16; offset += 16) {
            unsigned char *record = at(im, section->addr + offset, 16);
            if (!record || rd32(record + 12) != length) continue;
            unsigned char *string = at(im, rd32(record + 8), length + 1);
            if (!string || memcmp(string, text, length + 1)) continue;
            if (count < capacity) values[count] = section->addr + offset;
            count++;
        }
    }
    return count;
}

static uint32_t constant_string(Image *im, const char *text)
{
    uint32_t value = 0;
    (void)constant_strings(im, text, &value, 1);
    return value;
}

static uint32_t prebound_symbol(Image *im, const char *name)
{
    if (im->size < 28 || rd32(im->data) != 0xfeedfaceu) return 0;
    uint32_t count = rd32(im->data + 16);
    size_t offset = 28;
    for (uint32_t i = 0; i < count; i++) {
        if (offset > im->size || im->size - offset < 8) return 0;
        uint32_t cmd = rd32(im->data + offset), size = rd32(im->data + offset + 4);
        if (size < 8 || size > im->size - offset) return 0;
        if (cmd == 2 && size >= 24) {
            uint32_t sym = rd32(im->data + offset + 8);
            uint32_t nsym = rd32(im->data + offset + 12);
            uint32_t strings = rd32(im->data + offset + 16);
            uint32_t length = rd32(im->data + offset + 20);
            if (sym > im->size || nsym > (im->size - sym) / 12 ||
                strings > im->size || length > im->size - strings) return 0;
            for (uint32_t j = 0; j < nsym; j++) {
                unsigned char *n = im->data + sym + (size_t)j * 12;
                uint32_t index = rd32(n);
                if (index >= length || !memchr(im->data + strings + index, 0, length - index)) continue;
                if (strcmp((char *)im->data + strings + index, name)) continue;
                if ((n[4] & 0x0eu) != 0x0cu) return 0;
                return rd32(n + 8);
            }
        }
        offset += size;
    }
    return 0;
}

static int mov_immediate(Image *im, uint32_t pc, unsigned reg, unsigned value)
{
    unsigned char *p = at(im, pc, 4);
    return p && rd32(p) == (0xe3a00000u | (reg << 12) | value);
}

static void emit(Stub *s, uint32_t word)
{
    if (s->nwords >= 128) s->failed = 1;
    else s->words[s->nwords++] = word;
}

static void constant(Stub *s, unsigned reg, uint32_t value)
{
    if (s->nliterals >= 32 || s->nwords >= 128) { s->failed = 1; return; }
    unsigned i = s->nliterals++;
    s->literals[i] = value;
    s->fixups[i] = s->nwords;
    s->regs[i] = reg;
    emit(s, 0);
}

static void call(Stub *s, uint32_t target)
{
    int64_t delta = (int64_t)target - ((int64_t)s->base + s->nwords * 4 + 8);
    if ((delta & 3) || delta < -33554432 || delta > 33554428 || !target) {
        s->failed = 1;
        return;
    }
    emit(s, 0xeb000000u | ((uint32_t)(delta / 4) & 0x00ffffffu));
}

static void context(Stub *s)
{
    emit(s, 0xe1a00004u); /* mov r0, r4 */
}

static void set_value(Stub *s, uint32_t setter, uint32_t domain,
                      uint32_t key, uint32_t value, int indirect)
{
    context(s);
    if (domain) constant(s, 1, domain);
    else emit(s, 0xe3a01000u);
    constant(s, 2, key);
    constant(s, 3, value);
    if (indirect) emit(s, 0xe5933000u);
    call(s, setter);
}

static void notify(Stub *s, uint32_t helper, uint32_t name)
{
    constant(s, 0, name);
    emit(s, 0xe3a01000u);
    call(s, helper);
}

static int import_stub(Image *im, uint32_t stub, uint32_t symbol)
{
    unsigned char *p = at(im, stub, 8);
    if (!p || !symbol || rd32(p + 4) != 0xe59cf000u) return 0;
    uint32_t op = rd32(p);
    if ((op & 0xff7ff000u) != 0xe51fc000u) return 0;
    uint32_t pool = (op & 0x800000u) ? stub + 8 + (op & 4095) : stub + 8 - (op & 4095);
    p = at(im, pool, 4);
    if (!p || !(p = at(im, rd32(p), 4))) return 0;
    return rd32(p) == symbol;
}

static int outer_lock(Image *im, uint32_t function, uint32_t symbol)
{
    static const uint32_t words[] = {
        0xe3510001u, 0xe92d4080u, 0x13e00000u, 0xe28d7000u,
        0x18bd8080u, 0xe2800040u, 0, 0xe3a00000u, 0xe8bd8080u
    };
    unsigned char *p = at(im, function, sizeof(words));
    if (!p) return 0;
    for (size_t i = 0; i < 6; i++) {
        if (i == 5) continue;
        if (rd32(p + i * 4) != words[i]) return 0;
    }
    if (!import_stub(im, branch_call(im, function + 24), symbol)) return 0;
    if (rd32(p + 20) == 0xe2800040u && rd32(p + 28) == words[7] && rd32(p + 32) == words[8]) return 1;
    static const uint32_t checked[] = {
        0xe2502000u, 0x01a00002u, 0x08bd8080u, 0xe59f000cu,
        0xe59f100cu, 0, 0xe3a00000u, 0xe8bd8080u
    };
    p = at(im, function, 60);
    if (!p || rd32(p + 20) != 0xe2800044u) return 0;
    for (size_t i = 0; i < sizeof(checked) / sizeof(checked[0]); i++) {
        if (i != 5 && rd32(p + (i + 7) * 4) != checked[i]) return 0;
    }
    return branch_call(im, function + 48) ? 2 : 0;
}

static uint32_t recover_outer_lock(Image *im, uint32_t unlock)
{
    uint32_t mutex_unlock = prebound_symbol(im, "_pthread_mutex_unlock");
    uint32_t mutex_lock = prebound_symbol(im, "_pthread_mutex_lock"), found = 0;
    int kind = outer_lock(im, unlock, mutex_unlock);
    if (!kind) return 0;
    for (uint32_t pc = im->text; pc <= im->text + im->textsize - 4; pc += 4) {
        if (outer_lock(im, pc, mutex_lock) != kind) continue;
        if (found) return 0;
        found = pc;
    }
    return found;
}

static int patch_legacy_at(Image *im, uint32_t state, uint32_t search, int recognize)
{
    uint32_t end = function_end(im, state, 0);
    if (end <= state || (uint64_t)end - state > 16384) return 0;
    report_location(im, __func__, "legacy activation function", state);
    verbose_log(im, "%s: Finding activation constants and publication helpers%s...\n", __func__,
           recognize ? " for an existing patch" : "");
    uint32_t cache = constant_string(im, "com.apple.mobile.lockdown_cache");
    uint32_t key = constant_string(im, "ActivationState");
    uint32_t activated = constant_string(im, "Activated");
    uint32_t notification = constant_string(im, "com.apple.mobile.lockdown.activation_state");
    if (!cache || !key || !activated || !notification) return 0;

    Ref refs[MAX_REFS];
    uint32_t cache_values[16], setter = 0, cachepc = 0;
    size_t ncache = constant_strings(im, "com.apple.mobile.lockdown_cache", cache_values, 16);
    if (ncache > 16) return 0;
    for (size_t j = 0; j < ncache; j++) {
        size_t n = references(im, cache_values[j], refs, MAX_REFS);
        if (n > MAX_REFS) return 0;
        for (size_t i = 0; i < n; i++) {
            Ref *r = &refs[i];
            if (r->thumb || r->depth || r->reg != 1 || r->addr < search || r->addr >= end) continue;
            uint32_t pc = 0, candidate = next_call(im, r->addr + 4, end, 12, &pc);
            if (!candidate || (setter && (setter != candidate || cachepc != pc))) return 0;
            setter = candidate;
            cachepc = pc;
            cache = cache_values[j];
        }
    }
    if (!setter) return 0;
    uint32_t flags = 0;
    uint32_t lower = cachepc - search > 192 ? cachepc - 192 : search;
    for (uint32_t pc = lower; pc + 4 < cachepc; pc += 4) {
        if (!mov_immediate(im, pc, 3, 2)) continue;
        uint32_t f = next_call(im, pc + 4, cachepc, 6, NULL);
        if (f && f != setter) flags = f;
    }
    if (!flags) return 0;
    uint32_t notify_pc = 0;
    uint32_t notifier = next_call(im, cachepc + 4, end, 12, &notify_pc);
    if (!notifier || notifier == setter || notifier == flags) return 0;

    uint32_t lock = 0, unlock = 0, firstpc = 0;
    uint32_t first = recognize ? 0 : next_call(im, state, end, 24, &firstpc);
    for (uint32_t pc = state; !recognize && pc < firstpc; pc += 4) {
        if (mov_immediate(im, pc, 1, 1)) lock = first;
        else if (mov_immediate(im, pc, 1, 0)) lock = 0;
    }
    if (lock || recognize) {
        uint32_t lastpc = 0;
        for (uint32_t pc = search; pc <= end - 4; pc += 4) {
            uint32_t f = branch_call(im, pc);
            if (f) { unlock = f; lastpc = pc; }
        }
        int argument = 0;
        for (uint32_t pc = lastpc >= state + 16 ? lastpc - 16 : state; pc < lastpc; pc += 4) {
            if (mov_immediate(im, pc, 1, 1)) argument = 1;
        }
        if (recognize) {
            if (argument) {
                lock = recover_outer_lock(im, unlock);
                if (!lock) return 0;
            } else unlock = 0;
        } else if (!unlock || unlock == setter || unlock == notifier || !argument) return 0;
    }

    uint32_t brick = constant_string(im, "BrickState"), false_symbol = 0, brick_helper = 0;
    uint32_t brick_notification = constant_string(im, "com.apple.mobile.lockdown.brick_state");
    if (brick) {
        false_symbol = prebound_symbol(im, "_kCFBooleanFalse");
        if (!false_symbol || !brick_notification) return 0;
    } else {
        brick_helper = unique_function(im, "Disabling brick mode on the baseband");
        int called = 0;
        for (uint32_t pc = notify_pc + 4; pc <= end - 4; pc += 4) {
            if (branch_call(im, pc) == brick_helper && brick_helper) called = 1;
        }
        if (!called) return 0;
    }

    Stub s;
    memset(&s, 0, sizeof(s));
    s.im = im;
    s.base = state;
    emit(&s, 0xe92d4010u); /* push {r4, lr} */
    emit(&s, 0xe1a04000u);
    if (lock) {
        emit(&s, 0xe3a01001u);
        call(&s, lock);
    }
    set_value(&s, setter, 0, key, activated, 0);
    context(&s);
    emit(&s, 0xe3a01000u);
    constant(&s, 2, key);
    emit(&s, 0xe3a03002u);
    call(&s, flags);
    set_value(&s, setter, cache, key, activated, 0);
    uint32_t acknowledged = constant_string(im, "ActivationStateAcknowledged");
    uint32_t true_symbol = prebound_symbol(im, "_kCFBooleanTrue");
    if (acknowledged && true_symbol) set_value(&s, setter, 0, acknowledged, true_symbol, 1);
    if (brick) set_value(&s, setter, 0, brick, false_symbol, 1);
    notify(&s, notifier, notification);
    if (brick) notify(&s, notifier, brick_notification);
    else {
        emit(&s, 0xe3a00000u);
        call(&s, brick_helper);
    }
    if (lock) {
        context(&s);
        emit(&s, 0xe3a01001u);
        call(&s, unlock);
    }
    emit(&s, 0xe8bd8010u); /* pop {r4, pc} */
    unsigned code_words = s.nwords;
    for (unsigned i = 0; i < s.nliterals; i++) {
        unsigned literal_word = code_words + i;
        uint32_t distance = (literal_word - s.fixups[i]) * 4 - 8;
        if (distance > 4095) s.failed = 1;
        s.words[s.fixups[i]] = 0xe59f0000u | (s.regs[i] << 12) | distance;
        emit(&s, s.literals[i]);
    }
    if (s.failed || s.nwords * 4 > end - state) {
        im->error = "legacy publication stub does not fit the recovered function";
        return -1;
    }
    unsigned char bytes[512];
    for (unsigned i = 0; i < s.nwords; i++) wr32(bytes + i * 4, s.words[i]);
    unsigned char *original = at(im, state, s.nwords * 4);
    if (!original || (recognize && memcmp(original, bytes, s.nwords * 4))) return 0;
    report_location(im, __func__, "ActivationState constant", key);
    report_location(im, __func__, "Activated constant", activated);
    report_location(im, __func__, "activation cache domain", cache);
    report_location(im, __func__, "value setter", setter);
    report_location(im, __func__, "activation flags helper", flags);
    report_location(im, __func__, "notification helper", notifier);
    if (lock) {
        report_location(im, __func__, "lock helper", lock);
        report_location(im, __func__, "unlock helper", unlock);
    }
    if (brick) report_location(im, __func__, "BrickState constant", brick);
    else report_location(im, __func__, "baseband brick helper", brick_helper);
    verbose_log(im, "%s: %s ARM publication stub, %u bytes, %u literals\n", __func__,
           recognize ? "Verified existing" : "Prepared", s.nwords * 4, s.nliterals);
    if (!add_patch(im, state, bytes, s.nwords * 4)) return -1;
    im->activation = state;
    im->activation_name = "legacy";
    return 1;
}

int patch_legacy(Image *im)
{
    verbose_log(im, "%s: Finding legacy activation publication path...\n", __func__);
    if (im->textsize < 4 || im->minos >= 0x00030000u ||
        cstring(im, "Short circuiting activation state to Activated.") ||
        im->size < 28 || (rd32(im->data + 24) & 0x200000u)) {
        verbose_log(im, "%s: Image does not match the legacy publication layout\n", __func__);
        return 0;
    }
    uint32_t message = cstring(im, "Setting the activation state to Activated");
    Ref refs[MAX_REFS];
    size_t count = references(im, message, refs, MAX_REFS);
    if (!message || count > MAX_REFS) {
        verbose_log(im, "%s: No usable legacy activation log references found\n", __func__);
        return 0;
    }
    report_location(im, __func__, "activation log string", message);
    verbose_log(im, "%s: Found %zu activation log reference%s\n", __func__, count, count == 1 ? "" : "s");
    for (uint32_t pc = im->text; pc <= im->text + im->textsize - 4; pc += 4) {
        unsigned char *p = at(im, pc, 8);
        if (!p || rd32(p) != 0xe92d4010u) continue;
        uint32_t end = function_end(im, pc, 0);
        if (end <= pc || end - pc < 512) continue;
        int related = 0;
        for (size_t i = 0; i < count; i++) {
            if (!refs[i].thumb && !refs[i].depth && refs[i].addr >= pc + 512 && refs[i].addr < end)
                related = 1;
        }
        if (!related) continue;
        int result = patch_legacy_at(im, pc, pc + 512, 1);
        if (result) return result;
        im->error = "Legacy publication patch is incomplete or modified";
        return -1;
    }
    uint32_t state = unique_function(im, "Setting the activation state to Activated");
    return state ? patch_legacy_at(im, state, state, 0) : 0;
}
