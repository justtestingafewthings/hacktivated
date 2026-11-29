/* SPDX-License-Identifier: GPL-3.0-only */
#ifndef ATTRIBUTES_H
#define ATTRIBUTES_H

#include <stdio.h>

typedef struct FileAttributes FileAttributes;
FileAttributes *read_attributes(FILE *input);
int write_attributes(FILE *output, const FileAttributes *attributes);
void free_attributes(FileAttributes *attributes);

#endif
