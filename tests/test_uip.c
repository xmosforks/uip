/*
 * Tests of uIP which run on a host.
 *
 * Each case sends packets to uIP as a device driver would, and checks
 * what uIP does with them. Most are packets which uIP 1.0 mishandles:
 * see CHANGELOG.rst for the fault which each is about. A case runs in
 * a process of its own, so that one which does not return, or which
 * is stopped for an access outside a buffer, is reported and the rest
 * still run.
 */

#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

/* Some systems define this, which uip.h defines for itself. */
#undef HTONS

#include "uip.h"
#include "uip_arp.h"

/* From resolv.h, which cannot be included along with uip-conf.h here. */
void resolv_appcall(void);
void resolv_conf(u16_t *dnsserver);
void resolv_init(void);
void resolv_query(char *name);
void resolv_found(char *name, u16_t *ipaddr);

#define CHECK(condition)						\
  do {									\
    if(!(condition)) {							\
      printf("        line %d: %s\n", __LINE__, #condition);		\
      fflush(stdout);							\
      _exit(2);								\
    }									\
  } while(0)

enum { FIN = 1, SYN = 2, RST = 4, PSH = 8, ACK = 16, URG = 32 };

/* Where the headers are in a frame. */
enum { IP = 14, TCP = 34, UDP = 34, DNS = 42 };

u8_t *test_frame;

static const u8_t host[4] = {10, 0, 0, 1}, peer[4] = {10, 0, 0, 2};
static unsigned ip_id;

/*---------------------------------------------------------------------------*/
/* What uIP has given to the applications. */

static unsigned tcp_data_calls, tcp_longest, tcp_last;
static u8_t tcp_data[16];
static const char *tcp_reply;	/* Sent in reply to data, if not NULL. */
static unsigned udp_data_calls, udp_longest;
static const char *udp_reply;	/* Sent in reply to data, if not NULL. */
static unsigned found_calls, found_failures;
static u8_t found_address[4];

void
test_appcall(void)
{
  if(uip_newdata()) {
    ++tcp_data_calls;
    tcp_last = uip_datalen();
    if(tcp_last > tcp_longest) {
      tcp_longest = tcp_last;
    }
    if(tcp_last <= sizeof(tcp_data)) {
      memcpy(tcp_data, uip_appdata, tcp_last);
    }
    if(tcp_reply != NULL) {
      uip_send(tcp_reply, strlen(tcp_reply));
    }
  }
}

void
test_udp_appcall(void)
{
  if(uip_newdata()) {
    ++udp_data_calls;
    if(uip_datalen() > udp_longest) {
      udp_longest = uip_datalen();
    }
    if(udp_reply != NULL) {
      memcpy(uip_appdata, udp_reply, strlen(udp_reply));
      uip_udp_send(strlen(udp_reply));
    }
  }
  resolv_appcall();
}

void
resolv_found(char *name, u16_t *ipaddr)
{
  (void)name;
  ++found_calls;
  if(ipaddr == NULL) {
    ++found_failures;
  } else {
    memcpy(found_address, ipaddr, 4);
  }
}

/*---------------------------------------------------------------------------*/
/* Packets. */

static void
put16(u8_t *p, unsigned value)
{
  p[0] = value >> 8;
  p[1] = value;
}

static void
put32(u8_t *p, unsigned long value)
{
  put16(p, value >> 16);
  put16(p + 2, value & 0xffff);
}

static unsigned
get16(const u8_t *p)
{
  return (p[0] << 8) | p[1];
}

static unsigned long
get32(const u8_t *p)
{
  return ((unsigned long)get16(p) << 16) | get16(p + 2);
}

static unsigned
checksum(const u8_t *data, unsigned length, unsigned long sum)
{
  unsigned i;

  for(i = 0; i + 1 < length; i += 2) {
    sum += get16(data + i);
  }
  if(length & 1) {
    sum += data[length - 1] << 8;
  }
  while(sum >> 16) {
    sum = (sum & 0xffff) + (sum >> 16);
  }
  return sum;
}

static void
clear_frame(void)
{
  memset(test_frame, 0, UIP_BUFSIZE + 2);
}

/* The IP header of a frame, with any length and fragment field. */
static void
ip_header(unsigned protocol, unsigned length, unsigned fragment)
{
  u8_t *ip = test_frame + IP;

  test_frame[12] = 0x08;
  ip[0] = 0x45;
  put16(ip + 2, length);
  put16(ip + 4, ++ip_id);
  put16(ip + 6, fragment);
  ip[8] = 64;
  ip[9] = protocol;
  memcpy(ip + 12, peer, 4);
  memcpy(ip + 16, host, 4);
  put16(ip + 10, ~checksum(ip, 20, 0) & 0xffff);
}

static void
input(unsigned ip_bytes)
{
  uip_len = IP + ip_bytes;
  uip_input();
}

struct segment {
  unsigned port;
  unsigned long seq, ack;
  unsigned flags, urgent;
  const u8_t *options;
  unsigned option_length;
  const u8_t *data;
  unsigned length;
  unsigned words;		/* Header length to give, if not the true one. */
  unsigned ip_length;		/* IP length to give, if not the true one. */
};

/* Writes a TCP segment for port 80 and returns the number of bytes. */
static unsigned
tcp_bytes(const struct segment *s, u8_t *tcp)
{
  unsigned header = 20 + s->option_length, present = header + s->length;
  unsigned claimed = s->ip_length? s->ip_length - 20: present;
  u8_t pseudo[12];

  memset(tcp, 0, 20);
  put16(tcp, s->port);
  put16(tcp + 2, 80);
  put32(tcp + 4, s->seq);
  put32(tcp + 8, s->ack);
  tcp[12] = (s->words? s->words: header / 4) << 4;
  tcp[13] = s->flags;
  put16(tcp + 14, 8192);
  put16(tcp + 18, s->urgent);
  if(s->option_length) {
    memcpy(tcp + 20, s->options, s->option_length);
  }
  if(s->length) {
    memcpy(tcp + header, s->data, s->length);
  }
  memcpy(pseudo, peer, 4);
  memcpy(pseudo + 4, host, 4);
  pseudo[8] = 0;
  pseudo[9] = UIP_PROTO_TCP;
  put16(pseudo + 10, claimed);
  put16(tcp + 16, ~checksum(tcp, claimed < present? claimed: present,
			    checksum(pseudo, 12, 0)) & 0xffff);
  return present;
}

static void
tcp_input(const struct segment *s)
{
  unsigned present;

  clear_frame();
  present = tcp_bytes(s, test_frame + TCP);
  ip_header(UIP_PROTO_TCP, s->ip_length? s->ip_length: 20 + present, 0);
  input(20 + present);
}

/* The TCP flags of the frame which uIP has to send, or -1 for none. */
static int
reply_flags(void)
{
  return uip_len > 0? test_frame[TCP + 13]: -1;
}

static void
syn(unsigned port, const u8_t *options, unsigned option_length)
{
  struct segment s = {0};

  s.port = port;
  s.seq = 1000;
  s.flags = SYN;
  s.options = options;
  s.option_length = option_length;
  tcp_input(&s);
}

static unsigned long server_seq;

/* Opens a connection, whose next segment has a seq of 1001 and an ack
   of server_seq. */
static void
connect_from(unsigned port)
{
  static const u8_t mss[] = {2, 4, 0x05, 0xb4};
  struct segment s = {0};

  syn(port, mss, sizeof(mss));
  CHECK(reply_flags() == (SYN | ACK));
  server_seq = get32(test_frame + TCP + 4) + 1;
  s.port = port;
  s.seq = 1001;
  s.ack = server_seq;
  s.flags = ACK;
  tcp_input(&s);
  CHECK((uip_conns[0].tcpstateflags & UIP_TS_MASK) == UIP_ESTABLISHED);
}

static void
data_segment(struct segment *s, unsigned port, const char *data)
{
  memset(s, 0, sizeof(*s));
  s->port = port;
  s->seq = 1001;
  s->ack = server_seq;
  s->flags = ACK | PSH;
  s->data = (const u8_t *)data;
  s->length = strlen(data);
}

static void
fragment(unsigned protocol, unsigned offset, int more, const u8_t *data,
	 unsigned length)
{
  clear_frame();
  --ip_id;			/* Every fragment has the ID of its packet. */
  ip_header(protocol, 20 + length, (more? 0x2000: 0) | (offset >> 3));
  memcpy(test_frame + IP + 20, data, length);
  input(20 + length);
}

static void
restart(void)
{
  uip_ipaddr_t address;

  uip_init();
  uip_ipaddr(address, host[0], host[1], host[2], host[3]);
  uip_sethostaddr(address);
  uip_listen(HTONS(80));
}

/*---------------------------------------------------------------------------*/
/* The resolver. */

static const u8_t name[] = {3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l',
			    'e', 3, 'c', 'o', 'm', 0};
static const u8_t type_and_class[] = {0, 1, 0, 1};
static const u8_t answer[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4,
			      1, 2, 3, 4};
static unsigned dns_port, dns_id;
static u8_t body[128];
static unsigned body_length;

static void
add(const void *bytes, unsigned length)
{
  memcpy(body + body_length, bytes, length);
  body_length += length;
}

/* Asks for www.example.com, and takes the port and ID of the question. */
static void
ask(void)
{
  uip_ipaddr_t server;

  resolv_init();
  uip_ipaddr(server, peer[0], peer[1], peer[2], peer[3]);
  resolv_conf(server);
  resolv_query("www.example.com");
  uip_udp_periodic(0);
  CHECK(uip_len > 0);
  dns_port = get16(test_frame + UDP);
  dns_id = get16(test_frame + DNS);
  body_length = 0;
}

static void
udp_header(unsigned length)
{
  put16(test_frame + UDP, 53);
  put16(test_frame + UDP + 2, dns_port);
  put16(test_frame + UDP + 4, 8 + length);
}

/* Sends a DNS message with what has been added to body[]. The bytes
   beyond it are put in the frame after the packet, and are not a part
   of it. */
static void
dns_input(unsigned id, unsigned flags, unsigned answers, const u8_t *beyond,
	  unsigned beyond_length)
{
  u8_t *dns = test_frame + DNS;

  clear_frame();
  udp_header(12 + body_length);
  put16(dns, id);
  dns[2] = flags;
  put16(dns + 4, 1);
  put16(dns + 6, answers);
  memcpy(dns + 12, body, body_length);
  if(beyond_length) {
    memcpy(dns + 12 + body_length, beyond, beyond_length);
  }
  ip_header(UIP_PROTO_UDP, 20 + 8 + 12 + body_length, 0);
  input(20 + 8 + 12 + body_length);
  body_length = 0;
}

static void
good_reply(void)
{
  add(name, sizeof(name));
  add(type_and_class, sizeof(type_and_class));
  add(answer, sizeof(answer));
  dns_input(dns_id, 0x80, 1, NULL, 0);
}

static void
check_found(unsigned calls)
{
  static const u8_t address[] = {1, 2, 3, 4};

  CHECK(found_calls == calls);
  CHECK(found_failures == 0);
  CHECK(memcmp(found_address, address, 4) == 0);
}

/*---------------------------------------------------------------------------*/
/* TCP. */

static void
test_connection(void)
{
  struct segment s;

  connect_from(4000);
  CHECK(uip_conns[0].mss == 1460);
  data_segment(&s, 4000, "0123456789");
  tcp_input(&s);
  CHECK(tcp_data_calls == 1 && tcp_last == 10);
  CHECK(memcmp(tcp_data, "0123456789", 10) == 0);
  CHECK(reply_flags() == ACK);
}

static void
test_syn_without_mss(void)
{
  syn(4000, NULL, 0);
  CHECK(reply_flags() == (SYN | ACK));
  CHECK(uip_conns[0].mss == 536);
}

/* A poll of a connection with nothing to send, after another has sent. */
static void
test_poll_request(void)
{
  struct segment s;

  connect_from(4001);
  connect_from(4000);
  tcp_reply = "hello";
  data_segment(&s, 4000, "0123456789");
  tcp_input(&s);
  CHECK(uip_len == 40 + 5);
  CHECK(memcmp(test_frame + TCP + 20, "hello", 5) == 0);

  uip_poll_conn(&uip_conns[0]);
  CHECK(uip_len == 0);
}

/* CVE-2020-13988. */
static void
test_tcp_option_lengths(void)
{
  static const u8_t malformed[][4] = {
    {1, 1, 3, 0xfe},		/* Brings an 8-bit count back to zero. */
    {1, 1, 3, 0xff},
    {1, 3, 0xff, 0},
    {3, 0xff, 1, 1},
    {3, 1, 1, 1},		/* Shorter than an option can be. */
    {1, 1, 1, 2},		/* No room for a length. */
    {2, 4, 0, 0},		/* An MSS of zero. */
  };
  static const u8_t after_another[] = {3, 3, 7, 1, 2, 4, 0x02, 0x58};
  unsigned i;

  for(i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
    restart();
    syn(4000, malformed[i], 4);
    CHECK(reply_flags() == (SYN | ACK));
    CHECK(uip_conns[0].mss == 536);
  }
  restart();
  syn(4000, after_another, sizeof(after_another));
  CHECK(reply_flags() == (SYN | ACK));
  CHECK(uip_conns[0].mss == 600);
}

/* CVE-2020-13988: an MSS option which begins in the header and ends in
   the data. */
static void
test_tcp_option_beyond_header(void)
{
  static const u8_t options[] = {1, 1, 2, 4}, data[] = {0x05, 0xb4};
  struct segment s = {0};

  s.port = 4000;
  s.seq = 1000;
  s.flags = SYN;
  s.options = options;
  s.option_length = sizeof(options);
  s.data = data;
  s.length = sizeof(data);
  tcp_input(&s);
  CHECK(reply_flags() == (SYN | ACK));
  CHECK(uip_conns[0].mss == 536);
}

/* CVE-2020-13987. */
static void
test_ip_length(void)
{
  struct segment s = {0};
  unsigned length;

  s.port = 4000;
  s.seq = 1000;
  s.flags = SYN;
  for(length = 0; length < 20; length += 4) {
    clear_frame();
    tcp_bytes(&s, test_frame + TCP);
    ip_header(UIP_PROTO_TCP, length, 0);
    input(40);
    CHECK(uip_len == 0);
    CHECK(uip_conns[0].tcpstateflags == UIP_CLOSED);
  }
}

/* The fault of CVE-2026-18727, for TCP. */
static void
test_tcp_header_length(void)
{
  struct segment s = {0};

  /* A header which says it is longer than the packet. */
  s.port = 4000;
  s.seq = 1000;
  s.flags = SYN;
  s.words = 15;
  s.ip_length = 40;
  tcp_input(&s);
  CHECK(uip_len == 0);
  CHECK(uip_conns[0].tcpstateflags == UIP_CLOSED);

  /* A header which says it is shorter than a TCP header. */
  s.words = 4;
  tcp_input(&s);
  CHECK(uip_len == 0);
  CHECK(uip_conns[0].tcpstateflags == UIP_CLOSED);

  /* The same in a connection, where it would be given as data. */
  connect_from(4000);
  data_segment(&s, 4000, "");
  s.words = 15;
  s.ip_length = 40;
  tcp_input(&s);
  CHECK(tcp_data_calls == 0);
}

/* CVE-2020-17437. */
static void
test_urgent_pointer(void)
{
  struct segment s;

  connect_from(4000);
  data_segment(&s, 4000, "0123456789");
  s.flags |= URG;
  s.urgent = 1000;
  tcp_input(&s);
  CHECK(tcp_longest <= 10);

  /* Urgent data within the segment is discarded, as before. */
  s.urgent = 4;
  tcp_input(&s);
  CHECK(tcp_last == 6 && tcp_longest == 6);
  CHECK(memcmp(tcp_data, "456789", 6) == 0);
}

/*---------------------------------------------------------------------------*/
/* UDP. */

/* The fault of CVE-2026-18727, for UDP. */
static void
test_udp_length(void)
{
  unsigned length;

  ask();
  for(length = 20; length < 28; length += 4) {
    clear_frame();
    udp_header(0);
    ip_header(UIP_PROTO_UDP, length, 0);
    input(28);
    CHECK(udp_data_calls == 0);
  }
  clear_frame();
  udp_header(0);
  ip_header(UIP_PROTO_UDP, 28, 0);
  input(28);
  CHECK(udp_data_calls == 1 && udp_longest == 0);
}

/*---------------------------------------------------------------------------*/
/* IPv4 multicast, UIP_CONF_IPV4_MULTICAST. */

static const u8_t group[4] = {224, 0, 0, 251};

/* Sends four bytes from port 5353 to port 5353 of an address. */
static void
datagram_input(const u8_t *destination, unsigned protocol)
{
  u8_t *ip = test_frame + IP;

  clear_frame();
  put16(test_frame + UDP, 5353);
  put16(test_frame + UDP + 2, 5353);
  put16(test_frame + UDP + 4, 8 + 4);
  ip_header(protocol, 20 + 8 + 4, 0);
  memcpy(ip + 16, destination, 4);
  put16(ip + 10, 0);
  put16(ip + 10, ~checksum(ip, 20, 0) & 0xffff);
  input(20 + 8 + 4);
}

static void
test_multicast(void)
{
  static const u8_t other_group[4] = {224, 0, 0, 252};
  static const u8_t group_ethernet[6] = {0x01, 0x00, 0x5e, 0x00, 0x00, 0xfb};
  struct uip_udp_conn *conn;
  uip_ipaddr_t address;

  uip_ipaddr(address, group[0], group[1], group[2], group[3]);
  conn = uip_udp_new(&address, HTONS(5353));
  CHECK(conn != NULL);
  uip_udp_bind(conn, HTONS(5353));
  conn->ttl = 255;

  /* The connection is given what is sent to its group and to this
     host, and not what is sent to another group. */
  datagram_input(group, UIP_PROTO_UDP);
  CHECK(udp_data_calls == 1 && udp_longest == 4);
  datagram_input(host, UIP_PROTO_UDP);
  CHECK(udp_data_calls == 2);
  datagram_input(other_group, UIP_PROTO_UDP);
  CHECK(udp_data_calls == 2 && uip_len == 0);

  /* Only UDP is accepted for a group. */
  datagram_input(group, UIP_PROTO_TCP);
  CHECK(udp_data_calls == 2 && uip_len == 0);
  datagram_input(group, UIP_PROTO_ICMP);
  CHECK(udp_data_calls == 2 && uip_len == 0);

  /* What it sends goes to the group, at its Ethernet address. */
  udp_reply = "name";
  datagram_input(host, UIP_PROTO_UDP);
  CHECK(uip_len == 20 + 8 + 4);
  CHECK(memcmp(test_frame + IP + 16, group, 4) == 0);
  CHECK(test_frame[IP + 8] == 255);
  CHECK(get16(test_frame + UDP + 2) == 5353);
  uip_arp_out();
  CHECK(uip_len == IP + 20 + 8 + 4);
  CHECK(memcmp(test_frame, group_ethernet, 6) == 0);
}

/* A connection which is not to a group is not given what is sent to
   one, as it is not without the option. */
static void
test_multicast_other_connections(void)
{
  struct uip_udp_conn *conn;

  conn = uip_udp_new(NULL, HTONS(5353));
  CHECK(conn != NULL);
  uip_udp_bind(conn, HTONS(5353));
  datagram_input(host, UIP_PROTO_UDP);
  CHECK(udp_data_calls == 1);
  datagram_input(group, UIP_PROTO_UDP);
  CHECK(udp_data_calls == 1 && uip_len == 0);
}

/*---------------------------------------------------------------------------*/
/* The reassembly of IP fragments. */

static void
test_reassembly(void)
{
  static const u8_t options[20] = {2, 4, 0x05, 0xb4, 1, 1, 1, 1, 1, 1, 1, 1,
				   1, 1, 1, 1, 1, 1, 1, 1};
  struct segment s = {0};
  u8_t bytes[40];

  s.port = 4000;
  s.seq = 1000;
  s.flags = SYN;
  s.options = options;
  s.option_length = sizeof(options);
  CHECK(tcp_bytes(&s, bytes) == sizeof(bytes));
  ++ip_id;
  fragment(UIP_PROTO_TCP, 0, 1, bytes, 24);
  CHECK(uip_len == 0);
  fragment(UIP_PROTO_TCP, 24, 0, bytes + 24, 16);
  CHECK(reply_flags() == (SYN | ACK));
  CHECK(uip_conns[0].mss == 1460);
}

/* CVE-2020-17438. */
static void
test_fragment_at_end_of_buffer(void)
{
  static const u8_t data[16];
  const unsigned room = UIP_BUFSIZE - UIP_LLH_LEN;

  /* Fits the buffer only if the IP header is not allowed for. */
  ++ip_id;
  fragment(UIP_PROTO_UDP, (room - 16) & ~7u, 0, data, 16);
  CHECK(uip_len == 0);

  /* Ends where the buffer ends. */
  ++ip_id;
  fragment(UIP_PROTO_UDP, (room - 20 - 8) & ~7u, 0, data, 8);
  CHECK(uip_len == 0);
}

/* CVE-2020-17438: a packet with a part missing is not passed on. */
static void
test_reassembly_with_a_gap(void)
{
  u8_t bytes[8 + 128];

  ask();
  memset(bytes, 0xff, sizeof(bytes));
  put16(bytes, 53);
  put16(bytes + 2, dns_port);
  put16(bytes + 4, sizeof(bytes));
  put16(bytes + 6, 0);
  ++ip_id;
  fragment(UIP_PROTO_UDP, 0, 1, bytes, 64);
  fragment(UIP_PROTO_UDP, 128, 0, bytes + 128, 8);
  CHECK(udp_data_calls == 0);
  fragment(UIP_PROTO_UDP, 64, 1, bytes + 64, 64);
  CHECK(udp_data_calls == 1 && udp_longest == 128);
}

/*---------------------------------------------------------------------------*/
/* The DNS resolver. */

static void
test_dns_reply(void)
{
  ask();
  good_reply();
  check_found(1);
}

/* CVE-2020-24334: an answer which the header counts and the message
   does not have. */
static void
test_dns_answer_count(void)
{
  ask();
  add(name, sizeof(name));
  add(type_and_class, sizeof(type_and_class));
  dns_input(dns_id, 0x80, 1, answer, sizeof(answer));
  CHECK(found_calls == 0);
  good_reply();
  check_found(1);
}

/* CVE-2020-24334: an answer whose data is longer than the message. */
static void
test_dns_answer_length(void)
{
  static const u8_t other[] = {0xc0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 40};

  ask();
  add(name, sizeof(name));
  add(type_and_class, sizeof(type_and_class));
  add(other, sizeof(other));
  dns_input(dns_id, 0x80, 2, NULL, 0);
  CHECK(found_calls == 0);
  good_reply();
  check_found(1);
}

/* CVE-2020-17440: a name without the zero which ends it. */
static void
test_dns_name_without_end(void)
{
  u8_t beyond[1 + sizeof(type_and_class) + sizeof(answer)] = {0};

  memcpy(beyond + 1, type_and_class, sizeof(type_and_class));
  memcpy(beyond + 1 + sizeof(type_and_class), answer, sizeof(answer));
  ask();
  add(name, sizeof(name) - 1);
  dns_input(dns_id, 0x80, 1, beyond, sizeof(beyond));
  CHECK(found_calls == 0);
  good_reply();
  check_found(1);
}

/* CVE-2020-24335: a part of a name which is longer than the message. */
static void
test_dns_name_beyond_message(void)
{
  static const u8_t start[] = {20, 'a', 'b'};
  static const u8_t rest[] = {0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 5, 6, 7, 8};
  u8_t beyond[18 + sizeof(rest)];

  memset(beyond, 'x', 18);
  memcpy(beyond + 18, rest, sizeof(rest));
  ask();
  add(name, sizeof(name));
  add(type_and_class, sizeof(type_and_class));
  add(start, sizeof(start));
  dns_input(dns_id, 0x80, 1, beyond, sizeof(beyond));
  CHECK(found_calls == 0);
  good_reply();
  check_found(1);
}

/* CVE-2020-17439: a reply about another name. */
static void
test_dns_other_question(void)
{
  static const u8_t other[] = {4, 'e', 'v', 'i', 'l', 7, 'e', 'x', 'a', 'm',
			       'p', 'l', 'e', 3, 'n', 'e', 't', 0};
  static const u8_t forged[] = {0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4,
				9, 9, 9, 9};

  ask();
  add(other, sizeof(other));
  add(type_and_class, sizeof(type_and_class));
  add(forged, sizeof(forged));
  dns_input(dns_id, 0x80, 1, NULL, 0);
  CHECK(found_calls == 0);
  good_reply();
  check_found(1);
}

/* CVE-2020-17439: a message which is not a response, and one whose ID
   differs from that of the question in its upper byte alone. */
static void
test_dns_not_the_reply(void)
{
  ask();
  add(name, sizeof(name));
  add(type_and_class, sizeof(type_and_class));
  add(answer, sizeof(answer));
  dns_input(dns_id, 0, 1, NULL, 0);
  CHECK(found_calls == 0);

  add(name, sizeof(name));
  add(type_and_class, sizeof(type_and_class));
  add(answer, sizeof(answer));
  dns_input(dns_id ^ 0x0100, 0x80, 1, NULL, 0);
  CHECK(found_calls == 0);

  good_reply();
  check_found(1);
}

/*---------------------------------------------------------------------------*/

static int
run(const char *description, void (*test)(void))
{
  int status;
  pid_t pid;

  fflush(stdout);
  pid = fork();
  if(pid == 0) {
    alarm(5);
    test_frame = malloc(UIP_BUFSIZE + 2);
    restart();
    test();
    _exit(0);
  }
  if(pid < 0 || waitpid(pid, &status, 0) != pid) {
    perror("test");
    exit(2);
  }
  if(WIFEXITED(status) && WEXITSTATUS(status) == 0) {
    printf("ok      %s\n", description);
    return 0;
  }
  printf("FAILED  %s: %s\n", description,
	 WIFSIGNALED(status) && WTERMSIG(status) == SIGALRM?
	 "did not return":
	 WIFEXITED(status) && WEXITSTATUS(status) == 2?
	 "the check above": "stopped, for an access outside a buffer");
  return 1;
}

int
main(void)
{
  static const struct {
    const char *description;
    void (*test)(void);
  } tests[] = {
    {"TCP connection and data", test_connection},
    {"SYN without an MSS option", test_syn_without_mss},
    {"Poll request with nothing to send", test_poll_request},
    {"TCP option lengths (CVE-2020-13988)", test_tcp_option_lengths},
    {"TCP option beyond the header (CVE-2020-13988)",
     test_tcp_option_beyond_header},
    {"IP length shorter than the header (CVE-2020-13987)", test_ip_length},
    {"TCP header length (CVE-2026-18727)", test_tcp_header_length},
    {"UDP header length (CVE-2026-18727)", test_udp_length},
    {"TCP urgent pointer (CVE-2020-17437)", test_urgent_pointer},
    {"UDP connection to a multicast group", test_multicast},
    {"Multicast group and other UDP connections",
     test_multicast_other_connections},
    {"Reassembly of two fragments", test_reassembly},
    {"Fragment at the end of the buffer (CVE-2020-17438)",
     test_fragment_at_end_of_buffer},
    {"Reassembly with a part missing (CVE-2020-17438)",
     test_reassembly_with_a_gap},
    {"DNS reply", test_dns_reply},
    {"DNS answer count (CVE-2020-24334)", test_dns_answer_count},
    {"DNS answer length (CVE-2020-24334)", test_dns_answer_length},
    {"DNS name without an end (CVE-2020-17440)", test_dns_name_without_end},
    {"DNS name beyond the message (CVE-2020-24335)",
     test_dns_name_beyond_message},
    {"DNS reply about another name (CVE-2020-17439)",
     test_dns_other_question},
    {"DNS message which is not the reply (CVE-2020-17439)",
     test_dns_not_the_reply},
  };
  unsigned i, failed = 0;

  for(i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
    failed += run(tests[i].description, tests[i].test);
  }
  printf("%u of %u failed\n", failed,
	 (unsigned)(sizeof(tests) / sizeof(tests[0])));
  return failed != 0;
}
