/* SPDX-License-Identifier: GPL-3.0-only */
#include "patcher.h"
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

uint16_t rd16(const unsigned char *p) { return (uint16_t)(p[0] | (uint16_t)p[1] << 8); }
uint32_t rd32(const unsigned char *p) { return (uint32_t)rd16(p) | (uint32_t)rd16(p + 2) << 16; }
void wr16(unsigned char *p, uint16_t v) { p[0] = (unsigned char)v; p[1] = (unsigned char)(v >> 8); }
void wr32(unsigned char *p, uint32_t v) { wr16(p, (uint16_t)v); wr16(p + 2, (uint16_t)(v >> 16)); }

static int within(size_t offset, size_t length, size_t size)
{
    return offset <= size && length <= size - offset;
}

unsigned char *at(Image *im, uint32_t addr, size_t length)
{
    size_t i;
    for (i = 0; i < im->nsections; ++i) {
        Section *s = &im->sections[i];
        if (addr >= s->addr && within((size_t)(addr - s->addr), length, s->size) &&
            within((size_t)s->offset + addr - s->addr, length, im->size))
            return im->data + s->offset + addr - s->addr;
    }
    return NULL;
}

void verbose_log(Image *im, const char *format, ...)
{
    va_list args;
    if (!im->verbose) return;
    va_start(args, format);
    vprintf(format, args);
    va_end(args);
}

void report_location(Image *im, const char *finder, const char *name, uint32_t addr)
{
    if (!im->verbose) return;
    unsigned char *p = at(im, addr, 1);
    if (p)
        printf("%s: Found %s at file offset 0x%zx (VA 0x%08" PRIx32 ")\n",
               finder, name, im->file_offset + (size_t)(p - im->data), addr);
    else
        printf("%s: Found %s at VA 0x%08" PRIx32 "\n", finder, name, addr);
}

int parse_image(Image *im)
{
    uint32_t ncmds, cmdsize, starts = 0, startssize = 0, base = 0;
    size_t pos = 28, end, i;
    if (im->size < 28 || rd32(im->data) != 0xfeedface || rd32(im->data + 4) != 12 ||
        rd32(im->data + 12) != 2) {
        im->error = "Expected a 32-bit ARM Mach-O executable";
        return 0;
    }
    im->subtype = rd32(im->data + 8) & 0xffffff;
    if (im->subtype != 0 && im->subtype != 6 && im->subtype != 9 && im->subtype != 11) {
        im->error = "Unsupported ARM CPU subtype";
        return 0;
    }
    ncmds = rd32(im->data + 16); cmdsize = rd32(im->data + 20);
    if (!within(pos, cmdsize, im->size) || ncmds > cmdsize / 8) goto bad;
    end = pos + cmdsize;
    for (i = 0; i < ncmds; ++i) {
        uint32_t cmd, len;
        size_t j;
        if (!within(pos, 8, end)) goto bad;
        cmd = rd32(im->data + pos); len = rd32(im->data + pos + 4);
        if (len < 8 || (len & 3) || !within(pos, len, end)) goto bad;
        if (cmd == 1) {
            uint32_t count, va, vs, off, fs;
            if (len < 56) goto bad;
            va = rd32(im->data + pos + 24); vs = rd32(im->data + pos + 28);
            off = rd32(im->data + pos + 32); fs = rd32(im->data + pos + 36);
            if (vs > UINT32_MAX - va || !within(off, fs, im->size)) goto bad;
            if (!memcmp(im->data + pos + 8, "__TEXT\0", 7)) base = va;
            count = rd32(im->data + pos + 48);
            if (count > (len - 56) / 68) goto bad;
            for (j = 0; j < count; ++j) {
                size_t p = pos + 56 + j * 68;
                Section s;
                uint32_t type;
                memset(&s, 0, sizeof(s)); memcpy(s.name, im->data + p, 16);
                s.addr = rd32(im->data + p + 32); s.size = rd32(im->data + p + 36);
                s.offset = rd32(im->data + p + 40); s.flags = rd32(im->data + p + 56);
                type = s.flags & 0xff;
                if (s.size > UINT32_MAX - s.addr || s.addr < va || s.addr - va > vs ||
                    s.size > vs - (s.addr - va)) goto bad;
                if (type == 1 || type == 12 || type == 18 || s.size == 0) continue;
                if (!within(s.offset, s.size, im->size) || s.offset < off ||
                    s.offset - off != s.addr - va || !within(s.offset - off, s.size, fs)) goto bad;
                if (im->nsections == MAX_SECTIONS) goto bad;
                im->sections[im->nsections++] = s;
                if (!strcmp(s.name, "__text")) { im->text = s.addr; im->textsize = s.size; }
            }
        } else if (cmd == 0x21 || cmd == 0x2c) {
            if (len < 20 || rd32(im->data + pos + 16)) {
                im->error = "Encrypted executable, extract a decrypted lockdownd first";
                return 0;
            }
        } else if (cmd == 0x25) {
            if (len < 16) goto bad;
            im->minos = rd32(im->data + pos + 8);
        } else if (cmd == 0x32) {
            if (len < 24) goto bad;
            im->minos = rd32(im->data + pos + 12);
        } else if (cmd == 0x26) {
            if (len < 16) goto bad;
            starts = rd32(im->data + pos + 8); startssize = rd32(im->data + pos + 12);
            if (!within(starts, startssize, im->size)) goto bad;
        }
        pos += len;
    }
    if (pos != end || !im->text || !at(im, im->text, im->textsize)) goto bad;
    if (startssize) {
        uint32_t addr = base;
        pos = starts; end = pos + startssize;
        while (pos < end) {
            uint32_t value = 0;
            unsigned shift = 0, byte;
            do {
                if (pos == end || shift >= 35) goto bad;
                byte = im->data[pos++];
                if (shift == 28 && (byte & 0x70)) goto bad;
                value |= (uint32_t)(byte & 0x7f) << shift;
                shift += 7;
            } while (byte & 0x80);
            if (!value) break;
            if (value > UINT32_MAX - addr || im->nfunctions == MAX_FUNCTIONS) goto bad;
            addr += value;
            if (addr < im->text || addr - im->text >= im->textsize) goto bad;
            im->functions[im->nfunctions++] = addr & ~1u;
        }
    }
    return 1;
bad:
    im->error = "Malformed or unsupported Mach-O layout";
    return 0;
}

uint32_t cstring(Image *im, const char *str)
{
    size_t i, len = strlen(str) + 1;
    uint32_t found = 0;
    for (i = 0; i < im->nsections; ++i) {
        Section *s = &im->sections[i];
        size_t j;
        if (strcmp(s->name, "__cstring") && (s->flags & 0xff) != 2) continue;
        for (j = 0; len <= s->size && j <= s->size - len; ++j) {
            if (!memcmp(im->data + s->offset + j, str, len)) {
                if (found && found != s->addr + j) return 0;
                found = s->addr + (uint32_t)j;
            }
        }
    }
    return found;
}

uint32_t cfstring(Image *im, const char *str)
{
    uint32_t c = cstring(im, str), found = 0;
    size_t i, j, len = strlen(str);
    if (!c) return 0;
    for (i = 0; i < im->nsections; ++i) {
        Section *s = &im->sections[i];
        if (strcmp(s->name, "__cfstring")) continue;
        for (j = 0; j + 16 <= s->size; j += 16) {
            unsigned char *p = im->data + s->offset + j;
            if (rd32(p + 8) == c && rd32(p + 12) == len) {
                if (found) return 0;
                found = s->addr + (uint32_t)j;
            }
        }
    }
    return found;
}

int patch_image(Image *im)
{
    int r = patch_legacy(im);
    if (r == 0) r = patch_six(im);
    if (r == 0) r = patch_mad(im);
    if (r == 0) r = patch_native(im);
    return r;
}

int add_patch(Image *im, uint32_t addr, const unsigned char *bytes, size_t size)
{
    unsigned char *p = at(im, addr, size);
    size_t off, i;
    Patch *patch;
    if (!p || size > sizeof(im->patches[0].after) || im->npatches == MAX_PATCHES) goto bad;
    off = (size_t)(p - im->data);
    for (i = 0; i < im->npatches; ++i)
        if (off < im->patches[i].offset + im->patches[i].size && im->patches[i].offset < off + size)
            goto bad;
    patch = &im->patches[im->npatches++]; patch->offset = off; patch->size = size;
    memcpy(patch->before, p, size); memcpy(patch->after, bytes, size);
    return 1;
bad:
    im->error = "Invalid or overlapping patch locations";
    return 0;
}
