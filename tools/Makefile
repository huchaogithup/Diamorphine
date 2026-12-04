CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra

all: hids-test dia-rmmod

hids-test: hids_test.c
	$(CC) $(CFLAGS) -o $@ $<

dia-rmmod: dia_rmmod.c
	$(CC) $(CFLAGS) -static -o $@ $<

clean:
	rm -f hids-test dia-rmmod

.PHONY: all clean
