#!/usr/bin/env python3

__author__ = "NBTK"
__copyright__ = "Copyright 2022, NBTK"
__license__ = "BSD-3-Clause"
__version__ = "1.0.0rc1"

import argparse
import array
import errno
import itertools
import math
import select
import struct
import threading
import socket
import os
import sys
import time
from collections.abc import Iterator
from typing import Self, TypeAlias, cast

_Sockaddr: TypeAlias = tuple[str, int] | tuple[str, int, int, int]
# (addr, reached, unreachable, dst_ip, echo_msg)
_Message: TypeAlias = tuple[str, bool, str | None, bytes, bytes]


def resolve(host: str, family: int = socket.AF_UNSPEC,
            ) -> tuple[socket.AddressFamily, _Sockaddr]:
    """Returns (family, sockaddr) of the host.

    The first address in the order of the operating system is used, so the
    family follows its preference unless specified.
    """
    if family not in (socket.AF_UNSPEC, socket.AF_INET, socket.AF_INET6):
        raise ValueError('the "family" argument must be AF_UNSPEC, AF_INET or AF_INET6')
    infos = [(info[0], cast(_Sockaddr, info[4]))
             for info in socket.getaddrinfo(host, None, family, socket.SOCK_RAW)
             if info[0] in (socket.AF_INET, socket.AF_INET6)]
    # ipv4-mapped addresses are unreachable with icmpv6
    addrs = [info for info in infos
             if _pack_addr(info[0], info[1][0])[:12] != bytes(10) + b'\xff\xff']
    if not addrs:
        raise OSError('no IPv4 or IPv6 address was found')
    return addrs[0]


class _ICMPv4:
    family = socket.AF_INET
    proto = socket.IPPROTO_ICMP
    hop_limit_opt = (socket.IPPROTO_IP, socket.IP_TTL)
    recverr_opt = (socket.IPPROTO_IP, 11)  # IP_RECVERR on linux
    # where the address is in struct sockaddr_in
    sockaddr_addr = slice(4, 8)
    header_size = 20  # of the ip header of the probe packets
    # bpf: x = the size of the ip header, which precedes the icmp message
    filter_load_offset = (0xb1, 0, 0, 0)

    ECHO_REPLY = b'\x00\x00'
    ECHO_REQUEST = b'\x08\x00'
    TIME_EXCEEDED = b'\x0b\x00'

    DEST_UNREACHABLE = 3
    # the notation of the traceroute command on linux for each code
    UNREACHABLE_CODES = {0: '!N', 1: '!H', 2: '!P', 4: '!F', 5: '!S',
                         6: '!N', 7: '!H', 8: '!N', 9: '!X', 10: '!X',
                         11: '!N', 12: '!H', 13: '!X', 14: '!V', 15: '!C'}

    @staticmethod
    def strip_header(msg: bytes) -> bytes:
        # raw ipv4 sockets return messages including the ip header
        return msg[(msg[0] & 0x0f) * 4:]

    @staticmethod
    def parse_original(dgram: bytes) -> tuple[bytes, bytes]:
        # returns the destination address and the payload
        if len(dgram) < 20 or dgram[9] != socket.IPPROTO_ICMP:
            # matches no probe
            return b'', b''
        return dgram[16:20], dgram[(dgram[0] & 0x0f) * 4:]

    @staticmethod
    def checksum(msg: bytes) -> bytes:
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
    recverr_opt = (socket.IPPROTO_IPV6, 25)  # IPV6_RECVERR on linux
    # where the address is in struct sockaddr_in6
    sockaddr_addr = slice(8, 24)
    header_size = 40  # of the ip header of the probe packets
    # bpf: x = 0, because there is no ip header
    filter_load_offset = (0x01, 0, 0, 0)

    ECHO_REPLY = b'\x81\x00'
    ECHO_REQUEST = b'\x80\x00'
    TIME_EXCEEDED = b'\x03\x00'

    DEST_UNREACHABLE = 1
    UNREACHABLE_CODES = {0: '!N', 1: '!X', 2: '!H', 3: '!H'}

    @staticmethod
    def strip_header(msg: bytes) -> bytes:
        # raw ipv6 sockets never return the ip header
        return msg

    @staticmethod
    def parse_original(dgram: bytes) -> tuple[bytes, bytes]:
        # the probe packets have no extension headers
        if dgram[6:7] != bytes((socket.IPPROTO_ICMPV6,)):
            # matches no probe
            return b'', b''
        return dgram[24:40], dgram[40:]

    @staticmethod
    def checksum(msg: bytes) -> bytes:
        # the kernel calculates it because it covers the pseudo header
        return b'\x00\x00'


_ICMP: TypeAlias = type[_ICMPv4] | type[_ICMPv6]


def _pack_addr(family: int, addr: str) -> bytes:
    # removes the scope id of a link-local address, e.g. fe80::1%eth0
    return socket.inet_pton(family, addr.split('%')[0])


def _parse_error(icmp: _ICMP, icmp_type_code: bytes) -> tuple[bool, str | None]:
    """Returns (is_error, unreachable) of the icmp type with code."""
    if icmp_type_code == icmp.TIME_EXCEEDED:
        return True, None
    if len(icmp_type_code) == 2 and icmp_type_code[0] == icmp.DEST_UNREACHABLE:
        code = icmp_type_code[1]
        return True, icmp.UNREACHABLE_CODES.get(code, '!<%d>' % code)
    return False, None


class Response(tuple[str, float, bool]):
    """(from_addr, delay_sec, is_target) with the "unreachable" attribute.

    The attribute is None, or a str such as "!H" if the response is a
    destination unreachable message. It is not compared, because the class
    is compatible with a tuple of the three items.
    """

    unreachable: str | None

    def __new__(cls, addr: str, delay: float, is_target: bool,
                unreachable: str | None = None) -> Self:
        self = super().__new__(cls, (addr, delay, is_target))
        self.unreachable = unreachable
        return self

    def __getnewargs__(self) -> tuple[str, float, bool, str | None]:
        addr, delay, is_target = self
        return addr, delay, is_target, self.unreachable


def _expand_receive_buffer(sk: socket.socket) -> None:
    # the default size of linux is too small for the responses to 256 probes
    # that are received at once
    size = 1 << 19
    try:
        if sk.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < size:
            sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
    except OSError:
        pass


def _attach_filter(sk: socket.socket, icmp: _ICMP, ident: bytes | bytearray,
                   serial: int) -> None:
    """Lets a raw socket on linux receive only the responses to one call.

    Otherwise it also receives the ones to all the parallel calls. They would
    fill the receive buffer and delay reading.
    """
    # a classic bpf program: (code, jump if true, jump if false, operand)
    program = (
        icmp.filter_load_offset,  # x = the offset of the icmp message
        (0x50, 0, 0, 0),  # a = the icmp type, 1 byte at x
        (0x15, 2, 0, icmp.ECHO_REPLY[0]),  # skips 2 if a is an echo reply
        # a = the identifier and the sequence number of the original message
        (0x40, 0, 0, 8 + icmp.header_size + 4),
        (0x05, 0, 0, 1),  # skips 1
        (0x40, 0, 0, 4),  # a = the ones of the echo reply
        (0x74, 0, 0, 8),  # a >>= 8, which removes the ttl and the count
        (0x15, 0, 1, int.from_bytes(ident + bytes((serial,)), 'big')),
        (0x06, 0, 0, 0xffffffff),  # accepts the whole message
        (0x06, 0, 0, 0))  # drops it
    code = array.array('B', b''.join(struct.pack('=HBBI', *x) for x in program))
    # struct sock_fprog
    fprog = struct.pack('@HP', len(program), code.buffer_info()[0])
    try:
        sk.setsockopt(socket.SOL_SOCKET, 26, fprog)  # SO_ATTACH_FILTER
    except OSError:
        return
    # removes what was received before, which cannot be a response to this call
    while True:
        try:
            sk.recv(1)
        except OSError:
            break


class _Socket:
    SEND_ATTEMPTS = 1
    # how long all the calls of send() can wait for the send buffer in total,
    # unless the timeout is longer
    SEND_WAIT = 0.5

    ident: bytes | bytearray

    def __init__(self, icmp: _ICMP, socket_type: socket.SocketKind,
                 timeout: int | float) -> None:
        self.icmp = icmp
        self.send_wait = max(self.SEND_WAIT, timeout)
        self.sk = socket.socket(icmp.family, socket_type, icmp.proto)
        _expand_receive_buffer(self.sk)
        # a timeout of the socket would affect both sending and receiving,
        # which run in different threads
        self.sk.setblocking(False)

    def close(self) -> None:
        self.sk.close()

    def set_hop_limit(self, hop_limit: int) -> None:
        self.sk.setsockopt(*self.icmp.hop_limit_opt, hop_limit)

    def send(self, msg: bytes, sockaddr: _Sockaddr) -> float:
        """Returns the time of transmission."""
        attempts = 0
        while True:
            timestamp = time.monotonic()
            try:
                self.sk.sendto(msg, sockaddr)
                return timestamp
            except OSError as error:
                if (isinstance(error, BlockingIOError) or
                        error.errno == errno.ENOBUFS):
                    # the send buffer or the queue of the interface is full
                    if self.send_wait <= 0:
                        # gives up this probe as if it was lost on the way,
                        # in order not to lose the other results
                        return timestamp
                    time.sleep(0.001)
                    self.send_wait -= time.monotonic() - timestamp
                    continue
                attempts += 1
                if attempts >= self.SEND_ATTEMPTS:
                    raise

    def receive(self, timeout: int | float) -> list[_Message] | None:
        """Returns a list of (addr, reached, unreachable, dst_ip, echo_msg).

        Returns None if there was nothing to read.
        """
        if hasattr(select, 'poll'):
            poll = select.poll()
            poll.register(self.sk, select.POLLIN)
            # rounds up in order not to spin with 0 ms
            readable = bool(poll.poll(math.ceil(timeout * 1000)))
        else:
            readable = bool(select.select([self.sk], [], [], timeout)[0])
        return self._read() if readable else None

    def _read(self) -> list[_Message]:
        raise NotImplementedError


class _RawSocket(_Socket):
    """Requires super user privileges or CAP_NET_RAW."""

    def __init__(self, icmp: _ICMP, ident: bytes | bytearray, serial: int,
                 timeout: int | float) -> None:
        super().__init__(icmp, socket.SOCK_RAW, timeout)
        self.ident = ident
        if sys.platform.startswith('linux'):
            _attach_filter(self.sk, icmp, ident, serial)

    def _read(self) -> list[_Message]:
        try:
            msg, sockaddr = self.sk.recvfrom(4096)
        except OSError:
            return []
        addr = sockaddr[0]
        icmp_msg = self.icmp.strip_header(msg)
        icmp_type_code = icmp_msg[0:2]
        is_error, unreachable = _parse_error(self.icmp, icmp_type_code)
        if is_error:
            org_dst_ip, org_msg = self.icmp.parse_original(icmp_msg[8:])
            if org_msg[0:2] != self.icmp.ECHO_REQUEST:
                return []
            return [(addr, False, unreachable, org_dst_ip, org_msg)]
        if icmp_type_code == self.icmp.ECHO_REPLY:
            return [(addr, True, None, _pack_addr(self.icmp.family, addr), icmp_msg)]
        return []


class _LinuxPingSocket(_Socket):
    """Requires no privileges if net.ipv4.ping_group_range allows the group.

    The kernel uses the port number of the socket as the identifier, and
    returns icmp error messages through the error queue.
    """
    MSG_ERRQUEUE = 0x2000
    # struct sock_extended_err: errno, origin, type, code, pad, info, data
    EXTENDED_ERR = struct.Struct('=IBBBBII')
    ORIGINS = (2, 3)  # SO_EE_ORIGIN_ICMP, SO_EE_ORIGIN_ICMP6
    # each received error can make sendto() fail twice, when it is queued and
    # when the error before it is dequeued, and there are at most 256 probes.
    # this is enough to tell them from a permanent error.
    SEND_ATTEMPTS = 1024

    def __init__(self, icmp: _ICMP, ident: bytes | bytearray | None,
                 timeout: int | float) -> None:
        super().__init__(icmp, socket.SOCK_DGRAM, timeout)
        try:
            self.sk.setsockopt(*icmp.recverr_opt, 1)
            # otherwise sockets can share an identifier, and only one of them
            # receives the responses
            self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            # the kernel chooses an unused one if the port number is 0
            self.sk.bind(('', int.from_bytes(ident or b'', 'big')))
            self.ident = self.sk.getsockname()[1].to_bytes(2, 'big')
        except BaseException:
            self.sk.close()
            raise

    def _read(self) -> list[_Message]:
        return self.__receive_error() + self.__receive_reply()

    def __receive_error(self) -> list[_Message]:
        try:
            msg, ancdata, _, sockaddr = self.sk.recvmsg(
                4096, 512, self.MSG_ERRQUEUE)
        except OSError:
            return []
        for level, option, data in ancdata:
            if (level, option) != self.icmp.recverr_opt:
                continue
            offender = data[self.EXTENDED_ERR.size:][self.icmp.sockaddr_addr]
            if len(offender) != len(_pack_addr(self.icmp.family, sockaddr[0])):
                continue
            _, origin, icmp_type, code, _, _, _ = self.EXTENDED_ERR.unpack_from(data)
            is_error, unreachable = _parse_error(self.icmp,
                                                 bytes((icmp_type, code)))
            if origin in self.ORIGINS and is_error:
                # the message is the original echo request, and the address
                # is its destination
                return [(socket.inet_ntop(self.icmp.family, offender), False,
                         unreachable, _pack_addr(self.icmp.family, sockaddr[0]),
                         msg)]
        return []

    def __receive_reply(self) -> list[_Message]:
        try:
            msg, sockaddr = self.sk.recvfrom(4096)
        except OSError:
            # no message, or the error of a previous probe
            return []
        if msg[0:2] != self.icmp.ECHO_REPLY:
            return []
        return [(sockaddr[0], True, None,
                 _pack_addr(self.icmp.family, sockaddr[0]), msg)]


def _open_socket(icmp: _ICMP, ident: bytes | bytearray | None, serial: int,
                 timeout: int | float) -> _Socket:
    default_ident = (os.getpid() & 0xffff).to_bytes(2, 'big')
    try:
        return _RawSocket(icmp, default_ident if ident is None else ident,
                          serial, timeout)
    except PermissionError as error:
        if not sys.platform.startswith('linux'):
            raise
        raw_error = error
    try:
        return _LinuxPingSocket(icmp, ident, timeout)
    except PermissionError:
        raise raw_error


def _check_arguments(hop_limit: object, count: object, timeout: object,
                     ident: object) -> None:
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
    try:
        is_valid = 0 <= float(timeout) < float('inf')
    except OverflowError:
        # an int too large for the calculation with timestamps
        is_valid = False
    if not is_valid:
        raise ValueError('the "timeout" argument must be a finite number of 0 or more but ' +
                         str(timeout) + ' was given')
    if ident is not None:
        if not (isinstance(ident, bytes) or isinstance(ident, bytearray)):
            raise TypeError('the "ident" argument must be bytes type or bytearray type but ' +
                            type(ident).__name__ + ' type was given')
        if len(ident) != 2:
            raise ValueError('the size of "ident" argument must be 2 bytes')


class traceroute:
    __POLL_INTERVAL = 0.1

    __ECHO_MSG = b'underway on nuclear power'

    # the upper byte of the sequence numbers. it tells the responses to each
    # call of probe() in the same process, which has the same identifier.
    __serial: Iterator[int] = itertools.count(os.urandom(1)[0])

    def __recv_probe(self, sk: _Socket, host_ip: bytes, total: int,
                     timeout: int | float, xmit_records: dict[bytes, float],
                     recv_records: dict[bytes, tuple[float, str, bool, str | None]],
                     xmit_done: threading.Event, stop: threading.Event) -> None:
        # only the first response to each xmited probe counts and extends the
        # timeout, so that other messages can neither end nor prolong receiving
        last = time.monotonic()
        wait = max(timeout, 0.001)
        drain_until = None
        while len(recv_records) < total and not stop.is_set():
            if xmit_done.is_set():
                # the timeout starts after the last transmission
                last = max(last, *xmit_records.values())
                now = time.monotonic()
                wait = last + timeout - now
                if wait > 0:
                    drain_until = None
                elif drain_until is None:
                    # timed out, but reads what has already been received
                    drain_until = now + self.__POLL_INTERVAL
                elif now > drain_until:
                    # irrelevant messages keep arriving
                    break
            responses = sk.receive(min(max(wait, 0), self.__POLL_INTERVAL))
            if responses is None:
                if wait <= 0:
                    break
                continue
            recv_timestamp = time.monotonic()
            for addr, reached, unreachable, org_dst_ip, icmp_msg in responses:
                if org_dst_ip != host_ip:
                    continue
                if icmp_msg[4:6] != sk.ident:
                    continue
                record = icmp_msg[6:8]
                if record not in xmit_records or record in recv_records:
                    continue
                if _pack_addr(sk.icmp.family, addr) == host_ip:
                    reached = True
                recv_records[record] = (recv_timestamp,
                                        addr,
                                        reached,
                                        unreachable)
                last = recv_timestamp

    def __xmit_probe(self, sk: _Socket, icmp: _ICMP, sockaddr: _Sockaddr,
                     count: int, hop_limit: int, serial: int,
                     xmit_records: dict[bytes, float]) -> None:
        for ttl in range(1, hop_limit + 1):
            sk.set_hop_limit(ttl)
            for seq in range(count):
                # ttl is up to 64 and count is up to 4
                record = bytes((serial, (ttl - 1) << 2 | seq))
                msg = sk.ident + record + self.__ECHO_MSG
                csum = icmp.checksum(icmp.ECHO_REQUEST + msg)
                msg = icmp.ECHO_REQUEST + csum + msg
                # the receiver ignores the responses to unknown records
                xmit_records[record] = time.monotonic()
                # the port number must be 0 for raw ipv6 sockets on linux
                xmit_records[record] = sk.send(msg, sockaddr)

    def probe(self,
              host: str,
              hop_limit: int = 8,
              count: int = 1,
              timeout: int | float = 1.0,
              ident: bytes | bytearray | None = None,
              family: int = socket.AF_UNSPEC,
              ) -> list[list[Response | None]]:
        _check_arguments(hop_limit, count, timeout, ident)
        family, sockaddr = resolve(host, family)
        icmp = _ICMPv6 if family == socket.AF_INET6 else _ICMPv4
        host_ip = _pack_addr(family, sockaddr[0])
        xmit_records: dict[bytes, float] = {}  # the xmit timestamps in order of transmission
        recv_records: dict[bytes, tuple[float, str, bool, str | None]] = {}
        xmit_done = threading.Event()
        stop = threading.Event()
        serial = next(self.__serial) & 0xff
        sk = _open_socket(icmp, ident, serial, timeout)
        try:
            recv_thread = threading.Thread(target=self.__recv_probe,
                                           args=(sk,
                                                 host_ip,
                                                 count * hop_limit,
                                                 timeout,
                                                 xmit_records,
                                                 recv_records,
                                                 xmit_done,
                                                 stop))
            recv_thread.start()
            try:
                self.__xmit_probe(sk,
                                  icmp,
                                  sockaddr,
                                  count,
                                  hop_limit,
                                  serial,
                                  xmit_records)
                xmit_done.set()
                recv_thread.join()
            finally:
                # the thread is still running if an error occurred
                stop.set()
                recv_thread.join()
        finally:
            sk.close()
        results: list[list[Response | None]] = [[] for _ in range(hop_limit)]
        for record, xmit_timestamp in xmit_records.items():
            ttl = (record[1] >> 2) + 1
            try:
                recv_timestamp, addr, reached, unreachable = recv_records[record]
            except KeyError:
                results[ttl - 1].append(None)
                continue
            delay = recv_timestamp - xmit_timestamp
            if delay < 0:
                # not a response to the probe, which was not xmited yet
                results[ttl - 1].append(None)
                continue
            results[ttl - 1].append(Response(addr,
                                             delay,
                                             reached,
                                             unreachable))
        return results


def _last_hop_to_print(results: list[list[Response | None]]) -> int:
    """Returns the index of the last hop where something new was received.

    The same router rejects all the probes with higher hop limits, too, so
    only its first destination unreachable message is new.
    """
    last = -1
    rejecting_addrs: set[str] = set()
    for index, seq_results in enumerate(results):
        for result in seq_results:
            if result is None:
                continue
            if result.unreachable is None or result[0] not in rejecting_addrs:
                last = index
            if result.unreachable is not None:
                rejecting_addrs.add(result[0])
    return last


def _timeout_arg(value: str) -> float:
    try:
        timeout = float(value)
    except ValueError:
        timeout = -1
    if not 0 <= timeout < float('inf'):
        raise argparse.ArgumentTypeError('must be a finite number of 0 or more')
    return timeout


def main() -> int:
    parser = argparse.ArgumentParser(prog='tsubame',
                                     description='Quick Traceroute')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('-4', dest='family', action='store_const',
                       const=socket.AF_INET, help='use IPv4')
    group.add_argument('-6', dest='family', action='store_const',
                       const=socket.AF_INET6, help='use IPv6')
    parser.add_argument('-w', dest='timeout', type=_timeout_arg, default=1.0,
                        metavar='SECONDS',
                        help='time to wait for the next response '
                             '(default: %(default)s)')
    parser.add_argument('host', help='target host name or IP address')
    parser.set_defaults(family=socket.AF_UNSPEC)
    args = parser.parse_args()

    try:
        family, sockaddr = resolve(args.host, args.family)
        host = target = sockaddr[0]
        if len(sockaddr) == 4 and sockaddr[3] and '%' not in host:
            # link-local addresses need the scope id
            host += '%' + socket.if_indextoname(sockaddr[3])
            target += '%%%d' % sockaddr[3]
    except Exception as e:
        print('could not resolve the target host: %s' % e, file=sys.stderr)
        return 1
    hop_limit = 32
    count = 3
    print('traceroute to %s (%s), %s hops max' %
          (args.host, host, hop_limit))
    try:
        results = traceroute().probe(target, hop_limit, count, args.timeout,
                                     family=family)
    except Exception as e:
        print('an error occurred while sending probe packets: %s' % e, file=sys.stderr)
        return 1
    last_ttl = _last_hop_to_print(results)
    reached = False
    unreachable = False
    no_reply = '*'
    for ttl, seq_results in enumerate(results):
        print('%2d ' % (ttl + 1), end='')
        prev_addr: str | None = None
        for result in seq_results:
            addr = no_reply
            if result is not None:
                addr = result[0]
                reached = reached or result[2]
            if prev_addr is not None and addr != prev_addr:
                print('\n   ', end='')
            if prev_addr != addr or addr == no_reply:
                print(' %s' % addr, end='')
            if result is not None:
                print('  %0.3f ms' % (result[1] * 1e3),
                      end='')
                if result.unreachable is not None:
                    print(' %s' % result.unreachable, end='')
                    unreachable = True
            prev_addr = addr
        print('')
        if reached is True or (unreachable and ttl >= last_ttl):
            break

    return 0


if __name__ == '__main__':
    sys.exit(main())
