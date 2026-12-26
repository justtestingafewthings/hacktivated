# SPDX-License-Identifier: GPL-3.0-only
CC ?= cc
CPPFLAGS ?=
CFLAGS ?= -O2 -std=c99 -Wall -Wextra -pedantic
LDFLAGS ?=
LDLIBS ?=

ifeq ($(shell uname -s),Darwin)
MACOSX_DEPLOYMENT_TARGET ?= 10.6
export MACOSX_DEPLOYMENT_TARGET
endif

SOURCES = main.c macho.c arm.c native.c legacy.c six.c mad.c attributes.c
OBJECTS = $(SOURCES:.c=.o)

.PHONY: all clean
all: hacktivated

hacktivated: $(OBJECTS)
	$(CC) $(LDFLAGS) -o $@ $(OBJECTS) $(LDLIBS)

$(OBJECTS): patcher.h
main.o attributes.o: attributes.h

clean:
	$(RM) hacktivated $(OBJECTS)
