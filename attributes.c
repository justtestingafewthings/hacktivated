/* SPDX-License-Identifier: GPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#endif
#if defined(__linux__)
#define _DEFAULT_SOURCE
#endif
#include "attributes.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#if defined(__linux__) || defined(__APPLE__)
#include <sys/xattr.h>
#endif

typedef struct Attribute {
    char *name;
    void *value;
    size_t size;
    struct Attribute *next;
} Attribute;

struct FileAttributes {
    struct stat st;
    Attribute *extended;
};

void free_attributes(FileAttributes *attributes)
{
    if (!attributes) return;
    Attribute *a = attributes->extended;
    while (a) {
        Attribute *next = a->next;
        free(a->name); free(a->value); free(a);
        a = next;
    }
    free(attributes);
}

FileAttributes *read_attributes(FILE *input)
{
    FileAttributes *attributes = calloc(1, sizeof(*attributes));
    char *names = NULL;
    if (!attributes) return NULL;
    int fd = fileno(input);
    if (fstat(fd, &attributes->st)) goto failed;
#if defined(__linux__) || defined(__APPLE__)
#if defined(__APPLE__)
    ssize_t length = flistxattr(fd, NULL, 0, 0);
#else
    ssize_t length = flistxattr(fd, NULL, 0);
#endif
    if (length < 0 && errno != ENOTSUP) goto failed;
    if (length > 0) {
        names = malloc((size_t)length);
        if (!names) goto failed;
#if defined(__APPLE__)
        length = flistxattr(fd, names, (size_t)length, 0);
#else
        length = flistxattr(fd, names, (size_t)length);
#endif
        if (length < 0) goto failed;
        for (size_t pos = 0; pos < (size_t)length;) {
            size_t remaining = (size_t)length - pos;
            char *end = memchr(names + pos, 0, remaining);
            if (!end) { errno = EINVAL; goto failed; }
            Attribute *a = calloc(1, sizeof(*a));
            if (!a) goto failed;
            a->next = attributes->extended;
            attributes->extended = a;
            a->name = strdup(names + pos);
            if (!a->name) goto failed;
#if defined(__APPLE__)
            ssize_t size = fgetxattr(fd, a->name, NULL, 0, 0, 0);
#else
            ssize_t size = fgetxattr(fd, a->name, NULL, 0);
#endif
            if (size < 0) goto failed;
            size_t capacity = size ? (size_t)size : 1; /* Zero queries size only. */
            a->value = malloc(capacity);
            if (!a->value) goto failed;
#if defined(__APPLE__)
            size = fgetxattr(fd, a->name, a->value, capacity, 0, 0);
#else
            size = fgetxattr(fd, a->name, a->value, capacity);
#endif
            if (size < 0) goto failed;
            if ((size_t)size > capacity) { errno = ERANGE; goto failed; }
            a->size = (size_t)size;
            pos += (size_t)(end - (names + pos)) + 1;
        }
    }
#endif
    free(names);
    return attributes;
failed:;
    int saved = errno;
    free(names);
    free_attributes(attributes);
    errno = saved;
    return NULL;
}

int write_attributes(FILE *output, const FileAttributes *attributes)
{
    struct stat current;
    int fd = fileno(output);
    if (fflush(output) || fstat(fd, &current)) return 0;
    if ((current.st_uid != attributes->st.st_uid || current.st_gid != attributes->st.st_gid) &&
        fchown(fd, attributes->st.st_uid, attributes->st.st_gid)) return 0;
#if defined(__linux__) || defined(__APPLE__)
    for (Attribute *a = attributes->extended; a; a = a->next) {
#if defined(__APPLE__)
        if (fsetxattr(fd, a->name, a->value, a->size, 0, 0)) return 0;
#else
        if (fsetxattr(fd, a->name, a->value, a->size, 0)) return 0;
#endif
    }
#endif
    if (fchmod(fd, attributes->st.st_mode & 07777)) return 0;
#if defined(__APPLE__)
    struct timeval times[2] = {
        {attributes->st.st_atimespec.tv_sec, attributes->st.st_atimespec.tv_nsec / 1000},
        {attributes->st.st_mtimespec.tv_sec, attributes->st.st_mtimespec.tv_nsec / 1000}
    };
    return futimes(fd, times) == 0;
#else
    struct timespec times[2] = {attributes->st.st_atim, attributes->st.st_mtim};
    return futimens(fd, times) == 0;
#endif
}
