/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef PATCHER_H
#define PATCHER_H

#include <stddef.h>
#include <stdint.h>

#define MAX_SECTIONS 96
#define MAX_FUNCTIONS 16384
#define MAX_REFS 256
#define MAX_PATCHES 64

typedef struct { uint32_t addr, size, offset, flags; char name[17]; } Section;
typedef struct { uint32_t addr, value, start; unsigned reg, depth, thumb; } Ref;
typedef struct { size_t offset, size; unsigned char before[512], after[512]; } Patch;
typedef struct {
    unsigned char *data;
    size_t size;
    size_t file_offset;
    int verbose;
    uint32_t activation;
    const char *activation_name;
    Section sections[MAX_SECTIONS];
    size_t nsections;
    uint32_t functions[MAX_FUNCTIONS];
    size_t nfunctions;
    uint32_t text, textsize, minos, subtype;
    Patch patches[MAX_PATCHES];
    size_t npatches;
    const char *error;
} Image;

uint16_t rd16(const unsigned char *p);
uint32_t rd32(const unsigned char *p);
void wr16(unsigned char *p, uint16_t v);
void wr32(unsigned char *p, uint32_t v);
unsigned char *at(Image *im, uint32_t addr, size_t length);
int parse_image(Image *im);
void report_location(Image *im, const char *finder, const char *name, uint32_t addr);
void verbose_log(Image *im, const char *format, ...);
uint32_t cstring(Image *im, const char *s);
uint32_t cfstring(Image *im, const char *s);
size_t references(Image *im, uint32_t target, Ref *refs, size_t capacity);
uint32_t function_start(Image *im, uint32_t pc, unsigned thumb);
uint32_t function_end(Image *im, uint32_t pc, unsigned thumb);
int add_patch(Image *im, uint32_t addr, const unsigned char *bytes, size_t size);
int arm_branch(Image *im, uint32_t from, uint32_t to);
int thumb_branch(Image *im, uint32_t from, uint32_t to, size_t room);
int patch_legacy(Image *im);
int patch_native(Image *im);
int patch_six(Image *im);
int patch_mad(Image *im);
int patch_image(Image *im);

#endif
