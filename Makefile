CC     ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -std=gnu11

systrace: systrace.c
	$(CC) $(CFLAGS) -o $@ $<

test: systrace
	./test.sh

clean:
	rm -f systrace trace.out

.PHONY: test clean
