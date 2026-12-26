/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include "patcher.h"
#include "attributes.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

static uint32_t be32(const unsigned char *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static int write_all(int fd, const unsigned char *buf, size_t size)
{
    size_t done = 0;
    while (done < size) {
        size_t chunk = size - done;
        ssize_t w;
        if (chunk > (size_t)1 << 30) chunk = (size_t)1 << 30;
        w = write(fd, buf + done, chunk);
        if (w < 0) { if (errno == EINTR) continue; return 0; }
        done += (size_t)w;
    }
    return 1;
}

static int patch_slice(unsigned char *data, size_t size, size_t base, size_t *changed,
                       int verbose)
{
    Image *im = calloc(1, sizeof(*im));
    size_t i, j;
    int result;
    if (!im) { fprintf(stderr, "Out of memory\n"); return 0; }
    im->data = data; im->size = size; im->file_offset = base;
    im->verbose = verbose;
    verbose_log(im, "%s: Parsing Mach-O at file offset 0x%zx, %zu bytes...\n", __func__, base, size);
    if (!parse_image(im)) goto failed;
    verbose_log(im, "%s: CPU %s, %zu sections, %zu function starts\n", __func__,
           im->subtype == 6 ? "ARMv6" : im->subtype == 9 ? "ARMv7" :
           im->subtype == 11 ? "ARMv7s" : "ARM", im->nsections, im->nfunctions);
    if (im->minos)
        verbose_log(im, "%s: Minimum OS version %u.%u.%u\n", __func__,
               im->minos >> 16, (im->minos >> 8) & 255, im->minos & 255);
    report_location(im, __func__, "__text", im->text);
    if (!verbose) {
        printf("Detected %s executable\n", im->subtype == 6 ? "ARMv6" :
               im->subtype == 9 ? "ARMv7" : im->subtype == 11 ? "ARMv7s" : "ARM");
        printf("Finding activation patch...\n");
    }
    result = patch_legacy(im);
    if (result == 0) result = patch_six(im);
    if (result == 0) result = patch_mad(im);
    if (result == 0) result = patch_native(im);
    if (result <= 0 || !im->npatches) {
        if (!im->error) im->error = "Unsupported lockdownd activation code";
        goto failed;
    }
    if (!verbose) {
        unsigned char *p = at(im, im->activation, 1);
        if (p)
            printf("Found %s activation function at file offset 0x%zx\n",
                   im->activation_name, base + (size_t)(p - data));
    }
    for (i = 0; i < im->npatches; ++i) {
        Patch *p = &im->patches[i];
        size_t count = 0;
        for (j = 0; j < p->size; ++j) count += p->before[j] != p->after[j];
        if (count)
            printf("%sPatching file offset 0x%zx, %zu bytes (%zu bytes changed)\n",
                   verbose ? "patch_slice: " : "", base + p->offset, p->size, count);
        else
            printf("%sPatch at file offset 0x%zx already applied, %zu bytes verified\n",
                   verbose ? "patch_slice: " : "", base + p->offset, p->size);
        *changed += count;
        memcpy(data + p->offset, p->after, p->size);
    }
    free(im);
    return 1;
failed:
    fprintf(stderr, "%s\n", im->error ? im->error : "Unable to patch executable");
    free(im);
    return 0;
}

static int patch_file(unsigned char *data, size_t size, size_t *changed, int verbose)
{
    uint32_t magic = size >= 4 ? be32(data) : 0;
    if (magic == 0xcafebabe) {
        uint32_t count, i, j;
        if (size < 8 || !(count = be32(data + 4)) || count > 16 || count > (size - 8) / 20) goto bad;
        for (i = 0; i < count; ++i) {
            const unsigned char *a = data + 8 + i * 20;
            uint32_t off = be32(a + 8), len = be32(a + 12), align = be32(a + 16);
            if (be32(a) != 12 || align > 30 || (off & (((uint32_t)1 << align) - 1)) ||
                off < 8 + count * 20 || off > size || len > size - off || len < 28) goto bad;
            for (j = 0; j < i; ++j) {
                const unsigned char *b = data + 8 + j * 20;
                uint32_t boff = be32(b + 8), blen = be32(b + 12);
                if ((uint64_t)off < (uint64_t)boff + blen && (uint64_t)boff < (uint64_t)off + len) goto bad;
            }
            if (rd32(data + off + 4) != be32(a) || rd32(data + off + 8) != be32(a + 4)) goto bad;
        }
        for (i = 0; i < count; ++i) {
            const unsigned char *a = data + 8 + i * 20;
            uint32_t off = be32(a + 8), len = be32(a + 12);
            printf("%sProcessing universal slice %u of %u...\n",
                   verbose ? "patch_file: " : "", i + 1, count);
            if (!patch_slice(data + off, len, off, changed, verbose)) return 0;
        }
        return 1;
    }
    return patch_slice(data, size, 0, changed, verbose);
bad:
    fprintf(stderr, "Malformed or unsupported universal executable\n");
    return 0;
}

int main(int argc, char **argv)
{
    FILE *input, *output;
    unsigned char *data;
    long length;
    size_t changed = 0, size;
    int failed, verbose = 0, options = 1, npaths = 0, in_place = 0;
    const char *paths[2], *dest;
    for (int i = 1; i < argc; i++) {
        if (options && !strcmp(argv[i], "-v")) verbose = 1;
        else if (options && !strcmp(argv[i], "-i")) in_place = 1;
        else if (options && !strcmp(argv[i], "--")) options = 0;
        else if (options && argv[i][0] == '-' && argv[i][1]) {
            fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return 1;
        } else if (npaths < 2) paths[npaths++] = argv[i];
        else {
            fprintf(stderr, "Usage: %s [-v] [-i] infile [outfile]\n", argv[0]);
            return 1;
        }
    }
    if (npaths != (in_place ? 1 : 2)) {
        fprintf(stderr, "Usage: %s [-v] [-i] infile [outfile]\n", argv[0]);
        return 1;
    }
    setvbuf(stdout, NULL, _IOLBF, 0);
    printf("%sReading %s...\n", verbose ? "main: " : "", paths[0]);
    input = fopen(paths[0], "rb");
    if (!input) { fprintf(stderr, "Cannot open input: %s\n", strerror(errno)); return 1; }
    FileAttributes *attributes = read_attributes(input);
    if (!attributes) {
        fprintf(stderr, "Cannot read input attributes: %s\n", strerror(errno));
        fclose(input); return 1;
    }
    if (fseek(input, 0, SEEK_END) || (length = ftell(input)) < 0 || fseek(input, 0, SEEK_SET)) {
        fprintf(stderr, "Cannot read input size\n");
        free_attributes(attributes); fclose(input); return 1;
    }
    size = (size_t)length;
    if (size == 0) {
        fprintf(stderr, "Input file is empty\n");
        free_attributes(attributes); fclose(input); return 1;
    }
    data = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE, fileno(input), 0);
    if (data == MAP_FAILED) {
        fprintf(stderr, "Cannot map input: %s\n", strerror(errno));
        free_attributes(attributes); fclose(input); return 1;
    }
    if (!patch_file(data, size, &changed, verbose)) {
        munmap(data, size); free_attributes(attributes); fclose(input); return 1;
    }
    fclose(input);
    dest = in_place ? paths[0] : paths[1];
    if (in_place && !changed) {
        munmap(data, size); free_attributes(attributes);
        printf("Already patched, left %s unchanged\n", dest);
        return 0;
    }
    if (verbose) printf("%s: Writing %zu bytes to %s...\n", __func__, size, dest);
    /* in_place opens the original without truncating (the patched image is the
       same length), so the mmap of it stays valid while we write it back. */
    output = fopen(dest, in_place ? "r+b" : "wb");
    if (!output) {
        fprintf(stderr, "Cannot open output: %s\n", strerror(errno));
        munmap(data, size); free_attributes(attributes); return 1;
    }
    failed = !write_all(fileno(output), data, size);
    munmap(data, size);
    if (failed) fprintf(stderr, "Cannot write output: %s\n", strerror(errno));
    if (!failed && !write_attributes(output, attributes)) {
        fprintf(stderr, "Cannot preserve input attributes: %s\n", strerror(errno));
        failed = 1;
    }
    if (!failed && (fflush(output) || fsync(fileno(output)))) {
        fprintf(stderr, "Cannot flush output: %s\n", strerror(errno));
        failed = 1;
    }
    if (fclose(output)) failed = 1;
    free_attributes(attributes);
    if (failed) return 1;
    if (in_place) printf("Done, patched %s in place\n", dest);
    else if (changed) printf("Done, wrote %s\n", dest);
    else printf("Already patched, wrote unchanged output to %s\n", dest);
    return 0;
}
