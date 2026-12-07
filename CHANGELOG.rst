uIP change log
==============

Changes made in this fork since uIP 1.0. For the changes up to uIP 1.0 see
``uip-1.0-changelog.txt``.

Each revision of the fork is named for uIP 1.0, which has the tag
``uip-1-0``, and has a tag of its own name.

A fix is on by default, and names the setting for ``uip-conf.h`` which gives
the behaviour of uIP 1.0 when it is defined as 0.

uip-1-0+xmos.1
--------------

  * ADDED: A description of this fork and its known issues in ``README``, a
    ``LICENSE`` file and this change log.
  * ADDED: ``UIP_CONF_EXTERNAL_BUFFER``, an expression for packet buffer storage
    which the port supplies in place of ``uip_buf``.
  * ADDED: ``UIP_CONF_ACTIVE_OPEN``, which a port that only accepts connections
    can define as 0 to leave out ``uip_connect()``.
  * FIXED: uIP did not build with ``UIP_CONF_ACTIVE_OPEN`` defined as 0 and UDP
    enabled.
  * FIXED: ``uip_poll_conn()`` sent data on a connection whose application had
    none to send, of the length which another connection had last sent. The
    lengths are now cleared before the application is called
    (``UIP_CONF_POLL_RESET_LEN``).
  * FIXED: An incoming connection whose SYN had no MSS option used the MSS of
    an earlier connection, or an MSS of zero with which it could not send. It
    now starts with the IPv4 default of 536 bytes
    (``UIP_CONF_SYN_DEFAULT_MSS``).
  * FIXED: A packet whose IP header gave a length shorter than the IP header
    led to a checksum over some 64 kB of memory. It is now dropped
    (CVE-2020-13987, ``UIP_CONF_CHECK_IP_LENGTH``).
  * FIXED: A packet shorter than its TCP or UDP header gave the application a
    data length of some 64 kB. It is now dropped, as is a TCP header which
    gives a length of less than 20 bytes (reported for the copy of uIP in
    open-iscsi as CVE-2026-18727, ``UIP_CONF_CHECK_TRANSPORT_LENGTH``).
  * FIXED: The length of a TCP option in a SYN could make uIP loop for ever, or
    read the option from beyond the TCP header, and an MSS of zero was accepted.
    An option must now lie within the header, and an MSS of zero is ignored
    (CVE-2020-13988, ``UIP_CONF_CHECK_TCP_OPTIONS``).
  * FIXED: A TCP urgent pointer beyond the data of its segment gave the
    application a data length of some 64 kB. No more than the data in the
    segment is now discarded as urgent (CVE-2020-17437,
    ``UIP_CONF_CHECK_URGENT``).
  * ADDED: ``UIP_CONF_REASSEMBLY``, to turn on the reassembly of IP fragments
    from ``uip-conf.h``. Off by default, as before.
  * FIXED: With ``UIP_REASSEMBLY`` on, an IP fragment at the end of the
    reassembly buffer was written up to 20 bytes beyond it, a reassembled packet
    was passed on short by 20 bytes, and one with a part missing before its end
    was passed on as complete (CVE-2020-17438, ``UIP_CONF_CHECK_REASSEMBLY``).
  * FIXED: The DNS resolver read a name in a reply beyond the end of the message,
    where the name had no end or a part of it gave a length which ran past the
    message (CVE-2020-17440, CVE-2020-24335, ``UIP_CONF_RESOLV_CHECKS``).
  * FIXED: The DNS resolver read as many answers as the header of a reply gave,
    and as much of each as its length gave, beyond the end of the message
    (CVE-2020-24334, ``UIP_CONF_RESOLV_CHECKS``).
  * FIXED: The DNS resolver took any message with the ID of a question to be
    its reply. A reply must now be a response which repeats the question that
    was asked (CVE-2020-17439, ``UIP_CONF_RESOLV_CHECKS``).
  * ADDED: ``UIP_CONF_RESOLV_ID``, an expression with which a port supplies DNS
    transaction IDs that cannot be predicted. Without it they are as in uIP
    1.0.
  * ADDED: ``UIP_CONF_IPV4_MULTICAST``, with which a UDP connection to an IPv4
    multicast group receives what is sent to that group, and ``uip_arp_out()``
    gives what the connection sends the Ethernet address of the group. Off by
    default. There is no IGMP.
  * ADDED: Tests in ``tests``, which send the packets above to uIP on a host.
