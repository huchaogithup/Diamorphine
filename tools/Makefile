CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra

all: hids-test

hids-test: hids_test.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f hids-test

.PHONY: all clean
