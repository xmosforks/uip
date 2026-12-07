/**
 * \defgroup uipopt Configuration options for uIP
 * @{
 *
 * uIP is configured using the per-project configuration file
 * uipopt.h. This file contains all compile-time options for uIP and
 * should be tweaked to match each specific project. The uIP
 * distribution contains a documented example "uipopt.h" that can be
 * copied and modified for each project.
 *
 * \note Most of the configuration options in the uipopt.h should not
 * be changed, but rather the per-project uip-conf.h file.
 */

/**
 * \file
 * Configuration options for uIP.
 * \author Adam Dunkels <adam@dunkels.com>
 *
 * This file is used for tweaking various configuration options for
 * uIP. You should make a copy of this file into one of your project's
 * directories instead of editing this example "uipopt.h" file that
 * comes with the uIP distribution.
 */

/*
 * Copyright (c) 2001-2003, Adam Dunkels.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. The name of the author may not be used to endorse or promote
 *    products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE
 * GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
 * WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * This file is part of the uIP TCP/IP stack.
 *
 * $Id: uipopt.h,v 1.4 2006/06/12 08:00:31 adam Exp $
 *
 */

#ifndef __UIPOPT_H__
#define __UIPOPT_H__

#ifndef UIP_LITTLE_ENDIAN
#define UIP_LITTLE_ENDIAN  3412
#endif /* UIP_LITTLE_ENDIAN */
#ifndef UIP_BIG_ENDIAN
#define UIP_BIG_ENDIAN     1234
#endif /* UIP_BIG_ENDIAN */

#include "uip-conf.h"

/*------------------------------------------------------------------------------*/

/**
 * \name Static configuration options
 * @{
 *
 * These configuration options can be used for setting the IP address
 * settings statically, but only if UIP_FIXEDADDR is set to 1. The
 * configuration options for a specific node includes IP address,
 * netmask and default router as well as the Ethernet address. The
 * netmask, default router and Ethernet address are appliciable only
 * if uIP should be run over Ethernet.
 *
 * All of these should be changed to suit your project.
*/

/**
 * Determines if uIP should use a fixed IP address or not.
 *
 * If uIP should use a fixed IP address, the settings are set in the
 * uipopt.h file. If not, the macros uip_sethostaddr(),
 * uip_setdraddr() and uip_setnetmask() should be used instead.
 *
 * \hideinitializer
 */
#define UIP_FIXEDADDR    0

/**
 * Ping IP address asignment.
 *
 * uIP uses a "ping" packets for setting its own IP address if this
 * option is set. If so, uIP will start with an empty IP address and
 * the destination IP address of the first incoming "ping" (ICMP echo)
 * packet will be used for setting the hosts IP address.
 *
 * \note This works only if UIP_FIXEDADDR is 0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_PINGADDRCONF
#define UIP_PINGADDRCONF UIP_CONF_PINGADDRCONF
#else /* UIP_CONF_PINGADDRCONF */
#define UIP_PINGADDRCONF 0
#endif /* UIP_CONF_PINGADDRCONF */


/**
 * Specifies if the uIP ARP module should be compiled with a fixed
 * Ethernet MAC address or not.
 *
 * If this configuration option is 0, the macro uip_setethaddr() can
 * be used to specify the Ethernet address at run-time.
 *
 * \hideinitializer
 */
#define UIP_FIXEDETHADDR 0

/** @} */
/*------------------------------------------------------------------------------*/
/**
 * \name IP configuration options
 * @{
 *
 */
/**
 * The IP TTL (time to live) of IP packets sent by uIP.
 *
 * This should normally not be changed.
 */
#define UIP_TTL         64

/**
 * Turn on support for IP packet reassembly.
 *
 * uIP supports reassembly of fragmented IP packets. This features
 * requires an additonal amount of RAM to hold the reassembly buffer
 * and the reassembly code size is approximately 700 bytes.  The
 * reassembly buffer is of the same size as the uip_buf buffer
 * (configured by UIP_BUFSIZE).
 *
 * \note IP packet reassembly is not heavily tested.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_REASSEMBLY
#define UIP_REASSEMBLY UIP_CONF_REASSEMBLY
#else /* UIP_CONF_REASSEMBLY */
#define UIP_REASSEMBLY 0
#endif /* UIP_CONF_REASSEMBLY */

/**
 * The maximum time an IP fragment should wait in the reassembly
 * buffer before it is dropped.
 *
 */
#define UIP_REASS_MAXAGE 40

/**
 * Determines if the length in the IP header is checked.
 *
 * uIP 1.0 accepts a packet whose IP header gives a length which is
 * shorter than the IP header itself, and then calculates a checksum
 * over some 64 kB of memory (CVE-2020-13987). If this is turned on,
 * such a packet is dropped.
 *
 * This should be left on. Set UIP_CONF_CHECK_IP_LENGTH to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_CHECK_IP_LENGTH
#define UIP_CHECK_IP_LENGTH UIP_CONF_CHECK_IP_LENGTH
#else /* UIP_CONF_CHECK_IP_LENGTH */
#define UIP_CHECK_IP_LENGTH 1
#endif /* UIP_CONF_CHECK_IP_LENGTH */

/**
 * Determines if the TCP or UDP header is checked to lie within the
 * packet.
 *
 * uIP 1.0 takes the length of the data in a packet to be what is left
 * after the TCP header, of the length which that header gives, or
 * after the UDP header. If the packet is shorter than the header the
 * length wraps, and the application is given a length of some 64 kB.
 * The same fault in the copy of uIP in open-iscsi is CVE-2026-18727.
 * If this is turned on, such a packet is dropped, as is one whose TCP
 * header gives a length shorter than a TCP header.
 *
 * This should be left on. Set UIP_CONF_CHECK_TRANSPORT_LENGTH to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_CHECK_TRANSPORT_LENGTH
#define UIP_CHECK_TRANSPORT_LENGTH UIP_CONF_CHECK_TRANSPORT_LENGTH
#else /* UIP_CONF_CHECK_TRANSPORT_LENGTH */
#define UIP_CHECK_TRANSPORT_LENGTH 1
#endif /* UIP_CONF_CHECK_TRANSPORT_LENGTH */

/**
 * Determines if the lengths of IP fragments are checked.
 *
 * This only has an effect if UIP_REASSEMBLY is turned on. The
 * reassembly of uIP 1.0 does not allow for the IP header when it
 * checks that a fragment fits its buffer, and can write up to 20
 * bytes beyond it, or one byte beyond the map of what it has received
 * (CVE-2020-17438). It also passes on a packet which is short by the
 * length of the IP header, and one which has a part missing just
 * before the end. If this is turned on, a fragment which does not fit
 * is dropped along with its packet, and a packet is passed on when
 * all of it has been received.
 *
 * This should be left on. Set UIP_CONF_CHECK_REASSEMBLY to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_CHECK_REASSEMBLY
#define UIP_CHECK_REASSEMBLY UIP_CONF_CHECK_REASSEMBLY
#else /* UIP_CONF_CHECK_REASSEMBLY */
#define UIP_CHECK_REASSEMBLY 1
#endif /* UIP_CONF_CHECK_REASSEMBLY */

/** @} */

/*------------------------------------------------------------------------------*/
/**
 * \name UDP configuration options
 * @{
 */

/**
 * Toggles wether UDP support should be compiled in or not.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_UDP
#define UIP_UDP UIP_CONF_UDP
#else /* UIP_CONF_UDP */
#define UIP_UDP           0
#endif /* UIP_CONF_UDP */

/**
 * Toggles if UDP checksums should be used or not.
 *
 * \note Support for UDP checksums is currently not included in uIP,
 * so this option has no function.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_UDP_CHECKSUMS
#define UIP_UDP_CHECKSUMS UIP_CONF_UDP_CHECKSUMS
#else
#define UIP_UDP_CHECKSUMS 0
#endif

/**
 * The maximum amount of concurrent UDP connections.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_UDP_CONNS
#define UIP_UDP_CONNS UIP_CONF_UDP_CONNS
#else /* UIP_CONF_UDP_CONNS */
#define UIP_UDP_CONNS    10
#endif /* UIP_CONF_UDP_CONNS */

/**
 * The name of the function that should be called when UDP datagrams arrive.
 *
 * \hideinitializer
 */


/** @} */
/*------------------------------------------------------------------------------*/
/**
 * \name TCP configuration options
 * @{
 */

/**
 * Determines if support for opening connections from uIP should be
 * compiled in.
 *
 * If the applications that are running on top of uIP for this project
 * do not need to open outgoing TCP connections, this configration
 * option can be turned off to reduce the code size of uIP.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_ACTIVE_OPEN
#define UIP_ACTIVE_OPEN UIP_CONF_ACTIVE_OPEN
#else /* UIP_CONF_ACTIVE_OPEN */
#define UIP_ACTIVE_OPEN 1
#endif /* UIP_CONF_ACTIVE_OPEN */

/**
 * Determines if the length variables are cleared for a poll request.
 *
 * In uIP 1.0, uip_poll_conn() calls the application without clearing
 * uip_len and uip_slen. If the application has nothing to send, the
 * length of what another connection last sent is taken as data to
 * send on this one. The periodic timer clears both before it polls
 * the application. If this is turned on, a poll request does the
 * same.
 *
 * This should be left on. Set UIP_CONF_POLL_RESET_LEN to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_POLL_RESET_LEN
#define UIP_POLL_RESET_LEN UIP_CONF_POLL_RESET_LEN
#else /* UIP_CONF_POLL_RESET_LEN */
#define UIP_POLL_RESET_LEN 1
#endif /* UIP_CONF_POLL_RESET_LEN */

/**
 * The maximum number of simultaneously open TCP connections.
 *
 * Since the TCP connections are statically allocated, turning this
 * configuration knob down results in less RAM used. Each TCP
 * connection requires approximatly 30 bytes of memory.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_MAX_CONNECTIONS
#define UIP_CONNS       10
#else /* UIP_CONF_MAX_CONNECTIONS */
#define UIP_CONNS UIP_CONF_MAX_CONNECTIONS
#endif /* UIP_CONF_MAX_CONNECTIONS */


/**
 * The maximum number of simultaneously listening TCP ports.
 *
 * Each listening TCP port requires 2 bytes of memory.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_MAX_LISTENPORTS
#define UIP_LISTENPORTS 20
#else /* UIP_CONF_MAX_LISTENPORTS */
#define UIP_LISTENPORTS UIP_CONF_MAX_LISTENPORTS
#endif /* UIP_CONF_MAX_LISTENPORTS */

/**
 * Determines if support for TCP urgent data notification should be
 * compiled in.
 *
 * Urgent data (out-of-band data) is a rarely used TCP feature that
 * very seldom would be required.
 *
 * \hideinitializer
 */
#define UIP_URGDATA      0

/**
 * The initial retransmission timeout counted in timer pulses.
 *
 * This should not be changed.
 */
#define UIP_RTO         3

/**
 * The maximum number of times a segment should be retransmitted
 * before the connection should be aborted.
 *
 * This should not be changed.
 */
#define UIP_MAXRTX      8

/**
 * The maximum number of times a SYN segment should be retransmitted
 * before a connection request should be deemed to have been
 * unsuccessful.
 *
 * This should not need to be changed.
 */
#define UIP_MAXSYNRTX      5

/**
 * The TCP maximum segment size.
 *
 * This is should not be to set to more than
 * UIP_BUFSIZE - UIP_LLH_LEN - UIP_TCPIP_HLEN.
 */
#define UIP_TCP_MSS     (UIP_BUFSIZE - UIP_LLH_LEN - UIP_TCPIP_HLEN)

/**
 * Determines if a new connection starts with the default IPv4 MSS.
 *
 * In uIP 1.0 the MSS of an incoming connection is only set when its
 * SYN has an MSS option. Without the option, the connection has the
 * MSS of whichever connection last used its entry in the connection
 * table, or an MSS of zero and so cannot send. If this is turned on,
 * each incoming connection starts with an MSS of 536 bytes, or
 * UIP_TCP_MSS if that is smaller, which an MSS option in the SYN then
 * replaces.
 *
 * This should be left on. Set UIP_CONF_SYN_DEFAULT_MSS to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_SYN_DEFAULT_MSS
#define UIP_SYN_DEFAULT_MSS UIP_CONF_SYN_DEFAULT_MSS
#else /* UIP_CONF_SYN_DEFAULT_MSS */
#define UIP_SYN_DEFAULT_MSS 1
#endif /* UIP_CONF_SYN_DEFAULT_MSS */

/**
 * Determines if the options of a received SYN are checked.
 *
 * uIP 1.0 trusts the length of each TCP option in a SYN. A length can
 * be chosen to make it loop for ever, and an option is read even
 * where it runs past the end of the TCP header (CVE-2020-13988). It
 * also accepts an MSS of zero, with which a connection cannot send.
 * If this is turned on, an option which does not lie within the TCP
 * header ends the parsing of the options, and an MSS of zero is
 * ignored. The header itself is checked to lie within the packet by
 * UIP_CHECK_TRANSPORT_LENGTH.
 *
 * This should be left on. Set UIP_CONF_CHECK_TCP_OPTIONS to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_CHECK_TCP_OPTIONS
#define UIP_CHECK_TCP_OPTIONS UIP_CONF_CHECK_TCP_OPTIONS
#else /* UIP_CONF_CHECK_TCP_OPTIONS */
#define UIP_CHECK_TCP_OPTIONS 1
#endif /* UIP_CONF_CHECK_TCP_OPTIONS */

/**
 * Determines if the TCP urgent pointer is checked.
 *
 * Unless UIP_URGDATA is turned on, uIP discards urgent data by
 * removing as many bytes as the urgent pointer gives from the start
 * of the data. uIP 1.0 does not check that there is as much data as
 * that, and the length of the data wraps to some 64 kB when there is
 * not (CVE-2020-17437). If this is turned on, no more than the data
 * in the segment is discarded.
 *
 * This should be left on. Set UIP_CONF_CHECK_URGENT to 0 in
 * uip-conf.h for the behaviour of uIP 1.0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_CHECK_URGENT
#define UIP_CHECK_URGENT UIP_CONF_CHECK_URGENT
#else /* UIP_CONF_CHECK_URGENT */
#define UIP_CHECK_URGENT 1
#endif /* UIP_CONF_CHECK_URGENT */

/**
 * The size of the advertised receiver's window.
 *
 * Should be set low (i.e., to the size of the uip_buf buffer) is the
 * application is slow to process incoming data, or high (32768 bytes)
 * if the application processes data quickly.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_RECEIVE_WINDOW
#define UIP_RECEIVE_WINDOW UIP_TCP_MSS
#else
#define UIP_RECEIVE_WINDOW UIP_CONF_RECEIVE_WINDOW
#endif

/**
 * How long a connection should stay in the TIME_WAIT state.
 *
 * This configiration option has no real implication, and it should be
 * left untouched.
 */
#define UIP_TIME_WAIT_TIMEOUT 120


/** @} */
/*------------------------------------------------------------------------------*/
/**
 * \name ARP configuration options
 * @{
 */

/**
 * The size of the ARP table.
 *
 * This option should be set to a larger value if this uIP node will
 * have many connections from the local network.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_ARPTAB_SIZE
#define UIP_ARPTAB_SIZE UIP_CONF_ARPTAB_SIZE
#else
#define UIP_ARPTAB_SIZE 8
#endif

/**
 * The maxium age of ARP table entries measured in 10ths of seconds.
 *
 * An UIP_ARP_MAXAGE of 120 corresponds to 20 minutes (BSD
 * default).
 */
#define UIP_ARP_MAXAGE 120

/** @} */

/*------------------------------------------------------------------------------*/

/**
 * \name General configuration options
 * @{
 */

/**
 * The size of the uIP packet buffer.
 *
 * The uIP packet buffer should not be smaller than 60 bytes, and does
 * not need to be larger than 1500 bytes. Lower size results in lower
 * TCP throughput, larger size results in higher TCP throughput.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_BUFFER_SIZE
#define UIP_BUFSIZE     400
#else /* UIP_CONF_BUFFER_SIZE */
#define UIP_BUFSIZE UIP_CONF_BUFFER_SIZE
#endif /* UIP_CONF_BUFFER_SIZE */

/**
 * \def UIP_CONF_EXTERNAL_BUFFER
 *
 * Packet buffer storage supplied by the port.
 *
 * If defined in uip-conf.h, uIP does not allocate the uip_buf packet
 * buffer and uses this expression in its place. It must evaluate to a
 * pointer to u8_t which is suitably aligned for the packet headers
 * and has room for UIP_BUFSIZE + 2 bytes. This lets a port share one
 * buffer between uIP and its device driver.
 *
 * If it is not defined, uIP allocates the packet buffer itself.
 */


/**
 * Determines if statistics support should be compiled in.
 *
 * The statistics is useful for debugging and to show the user.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_STATISTICS
#define UIP_STATISTICS  0
#else /* UIP_CONF_STATISTICS */
#define UIP_STATISTICS UIP_CONF_STATISTICS
#endif /* UIP_CONF_STATISTICS */

/**
 * Determines if logging of certain events should be compiled in.
 *
 * This is useful mostly for debugging. The function uip_log()
 * must be implemented to suit the architecture of the project, if
 * logging is turned on.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_LOGGING
#define UIP_LOGGING     0
#else /* UIP_CONF_LOGGING */
#define UIP_LOGGING     UIP_CONF_LOGGING
#endif /* UIP_CONF_LOGGING */

/**
 * Broadcast support.
 *
 * This flag configures IP broadcast support. This is useful only
 * together with UDP.
 *
 * \hideinitializer
 *
 */
#ifndef UIP_CONF_BROADCAST
#define UIP_BROADCAST 0
#else /* UIP_CONF_BROADCAST */
#define UIP_BROADCAST UIP_CONF_BROADCAST
#endif /* UIP_CONF_BROADCAST */

/**
 * IPv4 multicast support.
 *
 * With this set, a UDP connection whose remote address is an IPv4
 * multicast group is given the packets which are sent to that group,
 * and those sent to this host from any address. What it sends goes to
 * the group, and uip_arp_out() gives such a packet the Ethernet
 * address of the group.
 *
 * There is no IGMP. This is for a group which needs no membership
 * report, such as that of mDNS on the local link.
 *
 * \hideinitializer
 */
#ifndef UIP_CONF_IPV4_MULTICAST
#define UIP_IPV4_MULTICAST 0
#else /* UIP_CONF_IPV4_MULTICAST */
#define UIP_IPV4_MULTICAST UIP_CONF_IPV4_MULTICAST
#endif /* UIP_CONF_IPV4_MULTICAST */

/**
 * Print out a uIP log message.
 *
 * This function must be implemented by the module that uses uIP, and
 * is called by uIP whenever a log message is generated.
 */
void uip_log(char *msg);

/**
 * The link level header length.
 *
 * This is the offset into the uip_buf where the IP header can be
 * found. For Ethernet, this should be set to 14. For SLIP, this
 * should be set to 0.
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_LLH_LEN
#define UIP_LLH_LEN UIP_CONF_LLH_LEN
#else /* UIP_CONF_LLH_LEN */
#define UIP_LLH_LEN     14
#endif /* UIP_CONF_LLH_LEN */

/** @} */
/*------------------------------------------------------------------------------*/
/**
 * \name CPU architecture configuration
 * @{
 *
 * The CPU architecture configuration is where the endianess of the
 * CPU on which uIP is to be run is specified. Most CPUs today are
 * little endian, and the most notable exception are the Motorolas
 * which are big endian. The BYTE_ORDER macro should be changed to
 * reflect the CPU architecture on which uIP is to be run.
 */

/**
 * The byte order of the CPU architecture on which uIP is to be run.
 *
 * This option can be either BIG_ENDIAN (Motorola byte order) or
 * LITTLE_ENDIAN (Intel byte order).
 *
 * \hideinitializer
 */
#ifdef UIP_CONF_BYTE_ORDER
#define UIP_BYTE_ORDER     UIP_CONF_BYTE_ORDER
#else /* UIP_CONF_BYTE_ORDER */
#define UIP_BYTE_ORDER     UIP_LITTLE_ENDIAN
#endif /* UIP_CONF_BYTE_ORDER */

/** @} */
/*------------------------------------------------------------------------------*/

/**
 * \name Appication specific configurations
 * @{
 *
 * An uIP application is implemented using a single application
 * function that is called by uIP whenever a TCP/IP event occurs. The
 * name of this function must be registered with uIP at compile time
 * using the UIP_APPCALL definition.
 *
 * uIP applications can store the application state within the
 * uip_conn structure by specifying the type of the application
 * structure by typedef:ing the type uip_tcp_appstate_t and uip_udp_appstate_t.
 *
 * The file containing the definitions must be included in the
 * uipopt.h file.
 *
 * The following example illustrates how this can look.
 \code

void httpd_appcall(void);
#define UIP_APPCALL     httpd_appcall

struct httpd_state {
  u8_t state;
  u16_t count;
  char *dataptr;
  char *script;
};
typedef struct httpd_state uip_tcp_appstate_t
 \endcode
 */

/**
 * \var #define UIP_APPCALL
 *
 * The name of the application function that uIP should call in
 * response to TCP/IP events.
 *
 */

/**
 * \var typedef uip_tcp_appstate_t
 *
 * The type of the application state that is to be stored in the
 * uip_conn structure. This usually is typedef:ed to a struct holding
 * application state information.
 */

/**
 * \var typedef uip_udp_appstate_t
 *
 * The type of the application state that is to be stored in the
 * uip_conn structure. This usually is typedef:ed to a struct holding
 * application state information.
 */
/** @} */
/** @} */

#endif /* __UIPOPT_H__ */
