#!/usr/bin/env python3

__author__ = "NBTK"
__copyright__ = "Copyright 2022, NBTK"
__license__ = "BSD-3-Clause"
__version__ = "0.8.2"

import argparse
import threading
import socket
import os
import sys
import time


def resolve(host, family=socket.AF_UNSPEC):
    """Returns (family, sockaddr) of the host.

    IPv4 is preferred if the host has both IPv4 and IPv6 addresses and
    the family is not specified.
    """
    if family not in (socket.AF_UNSPEC, socket.AF_INET, socket.AF_INET6):
        raise ValueError('the "family" argument must be AF_UNSPEC, AF_INET or AF_INET6')
    addrs = [(info[0], info[4])
             for info in socket.getaddrinfo(host, None, family, socket.SOCK_RAW)
             if info[0] in (socket.AF_INET, socket.AF_INET6) and
             # ipv4-mapped addresses are unreachable with icmpv6
             not info[4][0].lower().startswith('::ffff:')]
    if not addrs:
        raise OSError('no IPv4 or IPv6 address was found')
    # min() keeps the resolver's order within the same family
    return min(addrs, key=lambda a: a[0] != socket.AF_INET)


class _ICMPv4:
    family = socket.AF_INET
    proto = socket.IPPROTO_ICMP
    hop_limit_opt = (socket.IPPROTO_IP, socket.IP_TTL)

    # icmp types with code
    ECHO_REPLY = b'\x00\x00'
    ECHO_REQUEST = b'\x08\x00'
    TIME_EXCEEDED = b'\x0b\x00'

    @staticmethod
    def strip_header(msg):
        # raw ipv4 sockets return messages including the ip header
        return msg[(msg[0] & 0x0f) * 4:]

    @staticmethod
    def parse_original(dgram):
        # returns the destination address and the payload
        if len(dgram) < 20:
            # truncated, it matches no probe
            return b'', b''
        return dgram[16:20], dgram[(dgram[0] & 0x0f) * 4:]

    @staticmethod
    def checksum(msg):
        if len(msg) % 2:
            msg += b'\x00'
        csum = 0
        for i in range(0, len(msg), 2):
            csum += int.from_bytes(msg[i: i + 2], sys.byteorder)
        while csum >> 16:
            csum = (csum >> 16) + (csum & 0xffff)
        return (~csum & 0xffff).to_bytes(2, sys.byteorder)


class _ICMPv6:
    family = socket.AF_INET6
    proto = socket.IPPROTO_ICMPV6
    hop_limit_opt = (socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)

    # icmpv6 types with code
    ECHO_REPLY = b'\x81\x00'
    ECHO_REQUEST = b'\x80\x00'
    TIME_EXCEEDED = b'\x03\x00'

    @staticmethod
    def strip_header(msg):
        # raw ipv6 sockets never return the ip header
        return msg

    @staticmethod
    def parse_original(dgram):
        # the probe packets have no extension headers
        return dgram[24:40], dgram[40:]

    @staticmethod
    def checksum(msg):
        # the kernel calculates it because it covers the pseudo header
        return b'\x00\x00'


class traceroute:
    # the receiver checks if it should stop at this interval in seconds
    __POLL_INTERVAL = 0.1

    # icmp echo requests will be xmited with this message
    __ECHO_MSG = b'underway on nuclear power'

    @staticmethod
    def __pack_addr(family, addr):
        # removes the scope id of a link-local address, e.g. fe80::1%eth0
        return socket.inet_pton(family, addr.split('%')[0])

    def __recv_probe(self, sk, icmp, host_ip, total, timeout, ident,
                     xmit_records, recv_records, stop):
        # only the first response to each xmited probe counts and extends the
        # timeout, so that other messages can neither end nor prolong receiving
        last = time.monotonic()
        while len(recv_records) < total and not stop.is_set():
            remaining = last + timeout - time.monotonic()
            if remaining <= 0:
                break
            sk.settimeout(min(remaining, self.__POLL_INTERVAL))
            try:
                msg, sockaddr = sk.recvfrom(4096)
            except socket.timeout:
                continue
            recv_timestamp = time.monotonic()
            addr = sockaddr[0]
            reached = False
            icmp_msg = icmp.strip_header(msg)
            icmp_type_code = icmp_msg[0:2]
            if icmp_type_code == icmp.TIME_EXCEEDED:
                org_dst_ip, icmp_msg = icmp.parse_original(icmp_msg[8:])
            elif icmp_type_code == icmp.ECHO_REPLY:
                org_dst_ip = self.__pack_addr(icmp.family, addr)
                reached = True
            else:
                continue
            if org_dst_ip != host_ip:
                # the received message is not destined to me
                continue
            if icmp_msg[4:6] != ident:
                # the xmited message was sent by someone else
                continue
            record = icmp_msg[6:8]
            if record not in xmit_records or record in recv_records:
                # not xmited yet, or a duplicate
                continue
            recv_records[record] = (recv_timestamp,
                                    addr,
                                    reached)
            last = time.monotonic()

    def __xmit_probe(self, sk, icmp, sockaddr, count, hop_limit, ident,
                     xmit_records):
        for ttl in range(1, hop_limit + 1):
            sk.setsockopt(*icmp.hop_limit_opt, ttl)
            for seq in range(1, count + 1):
                record = ((ttl << 8) + seq).to_bytes(2, 'big')
                msg = ident + record + self.__ECHO_MSG
                csum = icmp.checksum(icmp.ECHO_REQUEST + msg)
                msg = icmp.ECHO_REQUEST + csum + msg
                xmit_records[record] = time.monotonic()
                # the port number must be 0 for raw ipv6 sockets on linux
                sk.sendto(msg, sockaddr)

    def probe(self, host, hop_limit=8, count=1, timeout=1.0, ident=None,
              family=socket.AF_UNSPEC):
        family, sockaddr = resolve(host, family)
        icmp = _ICMPv6 if family == socket.AF_INET6 else _ICMPv4
        host_ip = self.__pack_addr(family, sockaddr[0])
        if not isinstance(hop_limit, int):
            raise TypeError('the "hop_limit" argument must be int type but ' +
                            type(hop_limit).__name__ + ' type was given')
        if hop_limit < 1 or hop_limit > 64:
            raise ValueError('the "hop_limit" argument must be an int from 1 to 64 but ' +
                             str(hop_limit) + ' was given')
        if not isinstance(count, int):
            raise TypeError('the "count" argument must be int type but ' +
                            type(count).__name__ + ' type was given')
        if count < 1 or count > 4:
            raise ValueError('the "count" argument must be an int from 1 to 4 but ' +
                             str(count) + ' was given')
        if not isinstance(timeout, (int, float)):
            raise TypeError('the "timeout" argument must be int type or float type but ' +
                            type(timeout).__name__ + ' type was given')
        if not 0 <= timeout < float('inf'):
            raise ValueError('the "timeout" argument must be a finite number of 0 or more but ' +
                             str(timeout) + ' was given')
        if ident is None:
            ident = (os.getpid() & 0xffff).to_bytes(2, 'big')
        if not (isinstance(ident, bytes) or isinstance(ident, bytearray)):
            raise TypeError('the "ident" argument must be bytes type or bytearray type but ' +
                            type(ident).__name__ + ' type was given')
        if len(ident) != 2:
            raise ValueError('the size of "ident" argument must be 2 bytes')
        xmit_records = {}  # the xmit timestamps in order of transmission
        recv_records = {}  # the resluts will be stored to this map
        stop = threading.Event()
        sk = socket.socket(icmp.family, socket.SOCK_RAW, icmp.proto)
        try:
            recv_thread = threading.Thread(target=self.__recv_probe,
                                           args=(sk,
                                                 icmp,
                                                 host_ip,
                                                 count * hop_limit,
                                                 timeout,
                                                 ident,
                                                 xmit_records,
                                                 recv_records,
                                                 stop))
            recv_thread.start()
            try:
                self.__xmit_probe(sk,
                                  icmp,
                                  sockaddr,
                                  count,
                                  hop_limit,
                                  ident,
                                  xmit_records)
                recv_thread.join()
            finally:
                # the thread is still running if an error occurred
                stop.set()
                recv_thread.join()
        finally:
            sk.close()
        results = [[] for i in range(hop_limit)]
        for record, xmit_timestamp in xmit_records.items():
            ttl = record[0]
            try:
                recv_timestamp, addr, reached = recv_records[record]
            except KeyError:
                results[ttl - 1].append(None)
                continue
            delay = recv_timestamp - xmit_timestamp
            if delay < 0:
                raise ValueError('negative rtt')
            results[ttl - 1].append((addr,
                                     delay,
                                     reached))
        return results


def main():
    parser = argparse.ArgumentParser(prog='tsubame',
                                     description='Quick Traceroute')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('-4', dest='family', action='store_const',
                       const=socket.AF_INET, help='use IPv4')
    group.add_argument('-6', dest='family', action='store_const',
                       const=socket.AF_INET6, help='use IPv6')
    parser.add_argument('host', help='target host name or IP address')
    parser.set_defaults(family=socket.AF_UNSPEC)
    args = parser.parse_args()

    try:
        family, sockaddr = resolve(args.host, args.family)
        host = sockaddr[0]
        if family == socket.AF_INET6 and sockaddr[3] and '%' not in host:
            # link-local addresses need the scope id
            host += '%' + socket.if_indextoname(sockaddr[3])
    except Exception as e:
        print('could not resolve the target host: %s' % e, file=sys.stderr)
        return 1
    hop_limit = 32
    count = 3
    print('traceroute to %s (%s), %s hops max' %
          (args.host, host, hop_limit))
    try:
        results = traceroute().probe(host, hop_limit, count)
    except Exception as e:
        print('an error occurred while sending probe packets: %s' % e, file=sys.stderr)
        return 1
    reached = False
    no_reply = '*'
    for ttl, seq_results in enumerate(results):
        print('%2d ' % (ttl + 1), end='')
        prev_addr = None
        for result in seq_results:
            addr = no_reply
            if result is not None:
                addr, delay, is_target = result
                reached = reached or is_target
            if prev_addr is not None and addr != prev_addr:
                print('\n   ', end='')
            if addr is None:
                addr = no_reply
            if prev_addr != addr or addr == no_reply:
                print(' %s' % addr, end='')
            if addr != no_reply:
                print('  %0.3f ms' % (delay * 1e3),
                      end='')
            prev_addr = addr
        print('')
        if reached is True:
            break

    return 0


if __name__ == '__main__':
    sys.exit(main())
