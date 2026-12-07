/*
 * Configuration of uIP for the tests, which run on a host. UDP, the
 * reassembly of IP fragments and IPv4 multicast are on, so that all of
 * uIP is built.
 */
#ifndef __UIP_CONF_H__
#define __UIP_CONF_H__

#include <stdint.h>

typedef uint8_t u8_t;
typedef uint16_t u16_t;
typedef unsigned short uip_stats_t;

/* uIP works in a buffer which the tests allocate, of the size of the
   packet buffer and no more, so that a tool such as AddressSanitizer
   reports any access beyond it. */
extern u8_t *test_frame;
#define UIP_CONF_EXTERNAL_BUFFER test_frame
#define UIP_CONF_BUFFER_SIZE     1514

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define UIP_CONF_BYTE_ORDER      UIP_BIG_ENDIAN
#else
#define UIP_CONF_BYTE_ORDER      UIP_LITTLE_ENDIAN
#endif

#define UIP_CONF_MAX_CONNECTIONS 4
#define UIP_CONF_MAX_LISTENPORTS 2
#define UIP_CONF_UDP             1
#define UIP_CONF_UDP_CONNS       2
#define UIP_CONF_REASSEMBLY      1
#define UIP_CONF_IPV4_MULTICAST  1

typedef int uip_tcp_appstate_t;
void test_appcall(void);
#define UIP_APPCALL test_appcall

/* resolv.c includes resolv.h before this file, which defines these for
   the resolver alone. uIP calls the tests, which call the resolver. */
#ifndef __RESOLV_H__
typedef int uip_udp_appstate_t;
#endif
#ifndef UIP_UDP_APPCALL
void test_udp_appcall(void);
#define UIP_UDP_APPCALL test_udp_appcall
#endif

#ifdef TEST_UIP_1_0
/* The behaviour of uIP 1.0, to show what each test detects. */
#define UIP_CONF_POLL_RESET_LEN         0
#define UIP_CONF_SYN_DEFAULT_MSS        0
#define UIP_CONF_CHECK_IP_LENGTH        0
#define UIP_CONF_CHECK_TRANSPORT_LENGTH 0
#define UIP_CONF_CHECK_TCP_OPTIONS      0
#define UIP_CONF_CHECK_URGENT           0
#define UIP_CONF_CHECK_REASSEMBLY       0
#define UIP_CONF_RESOLV_CHECKS          0
#endif

#endif /* __UIP_CONF_H__ */
