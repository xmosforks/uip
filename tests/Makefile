# Tests of uIP which run on a host.
#
#   make          builds and runs the tests
#   make uip-1.0  runs them with the fixes of this fork turned off, to show
#                 what each detects. Most of them are then expected to fail.
#
# AddressSanitizer reports an access beyond the packet buffer or another
# buffer. Without it (SANITIZE=) such an access can go unnoticed.

CC ?= cc
SANITIZE ?= -fsanitize=address
CFLAGS ?= -std=gnu11 -g -O1 -w
INCLUDES = -I. -I../uip -I../apps/resolv
SOURCES = test_uip.c ../uip/uip.c ../uip/uip_arp.c ../apps/resolv/resolv.c
HEADERS = uip-conf.h ../uip/uip.h ../uip/uipopt.h ../uip/uip_arp.h \
	../apps/resolv/resolv.h

check: test_uip
	./test_uip

uip-1.0: test_uip_1_0
	-./test_uip_1_0 2>/dev/null

test_uip: $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(SANITIZE) $(INCLUDES) $(SOURCES) -o $@

test_uip_1_0: $(SOURCES) $(HEADERS)
	$(CC) $(CFLAGS) $(SANITIZE) -DTEST_UIP_1_0 $(INCLUDES) $(SOURCES) -o $@

clean:
	rm -rf test_uip test_uip_1_0 *.dSYM

.PHONY: check uip-1.0 clean
