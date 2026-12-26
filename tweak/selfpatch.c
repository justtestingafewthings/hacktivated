/* SPDX-License-Identifier: GPL-3.0-only */

#define _POSIX_C_SOURCE 200809L
#include "patcher.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <mach/mach.h>
#include <mach-o/dyld.h>
#include <libkern/OSCacheControl.h>

#ifdef DEBUG
#include <syslog.h>
#define LOG(fmt, ...) syslog(LOG_NOTICE, "hacktivated: " fmt, ##__VA_ARGS__)
#else
#define LOG(fmt, ...) ((void)0)
#endif

#define HIDDEN __attribute__((visibility("hidden")))
HIDDEN void *memcpy(void *d, const void *s, size_t n)
{ unsigned char *a = d; const unsigned char *b = s; while (n--) *a++ = *b++; return d; }
HIDDEN void *memset(void *d, int c, size_t n)
{ unsigned char *a = d; while (n--) *a++ = (unsigned char)c; return d; }
HIDDEN int memcmp(const void *x, const void *y, size_t n)
{ const unsigned char *a = x, *b = y; while (n--) { if (*a != *b) return *a - *b; a++; b++; } return 0; }
HIDDEN size_t strlen(const char *s)
{ const char *p = s; while (*p) p++; return (size_t)(p - s); }
HIDDEN int strcmp(const char *a, const char *b)
{ while (*a && *a == *b) { a++; b++; } return (int)(unsigned char)*a - (int)(unsigned char)*b; }
HIDDEN unsigned __udivsi3(unsigned a, unsigned b)
{
    unsigned q = 0, r = 0;
    if (!b) return 0;
    for (int i = 31; i >= 0; --i) {
        r = (r << 1) | ((a >> i) & 1u);
        if (r >= b) { r -= b; q |= 1u << i; }
    }
    return q;
}

static uint32_t fileoff_to_va(Image *im, size_t off)
{
    for (size_t i = 0; i < im->nsections; ++i) {
        Section *s = &im->sections[i];
        if (off >= s->offset && off < (size_t)s->offset + s->size)
            return s->addr + (uint32_t)(off - s->offset);
    }
    return 0;
}

static int write_live(void *addr, const unsigned char *bytes, size_t size)
{
    mach_port_t task = mach_task_self();
    uintptr_t page = (uintptr_t)addr & ~((uintptr_t)PAGE_SIZE - 1);
    vm_size_t len = ((uintptr_t)addr + size) - page;
    if (vm_protect(task, page, len, FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY))
        return 0;
    memcpy(addr, bytes, size);
    if (vm_protect(task, page, len, FALSE, VM_PROT_READ | VM_PROT_EXECUTE))
        LOG("warning: could not restore r-x at %p", addr);
    sys_icache_invalidate(addr, size);
    return 1;
}

__attribute__((constructor))
static void hacktivate_selfpatch(void)
{
    const char *path = _dyld_get_image_name(0);
    intptr_t slide = _dyld_get_image_vmaddr_slide(0);
    struct stat st;
    unsigned char *map;
    Image *im;
    int fd;

    if (!path || (fd = open(path, O_RDONLY)) < 0) return;
    if (fstat(fd, &st) || st.st_size < 28) { close(fd); return; }
    map = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) return;

    im = calloc(1, sizeof(*im));
    if (im) {
        im->data = map;
        im->size = (size_t)st.st_size;
        if (parse_image(im) && patch_image(im) > 0) {
            LOG("patching %zu site(s) in %s", im->npatches, path);
            for (size_t i = 0; i < im->npatches; ++i) {
                uint32_t va = fileoff_to_va(im, im->patches[i].offset);
                if (va && !write_live((void *)((uintptr_t)va + slide),
                                      im->patches[i].after, im->patches[i].size))
                    LOG("vm_protect failed at VA 0x%x", va);
            }
        } else {
            LOG("no activation layout matched in %s", path);
        }
        free(im);
    }
    munmap(map, (size_t)st.st_size);
}
