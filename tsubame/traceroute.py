#!/usr/bin/env python3

__author__ = "NBTK"
__copyright__ = "Copyright 2022, NBTK"
__license__ = "BSD-3-Clause"
__version__ = "1.0.0rc1"

import argparse
import array
import errno
import itertools
import select
import struct
import socket
import os
import sys
import time
from typing import Self, TypeAlias, cast

_Sockaddr: TypeAlias = tuple[str, int] | tuple[str, int, int, int]
# (addr, unreachable, dst_ip, echo_msg)
_Message: TypeAlias = tuple[str, str | None, bytes, bytes]


def resolve(host: str, family: int = socket.AF_UNSPEC,
            ) -> tuple[socket.AddressFamily, _Sockaddr]:
    """Returns the first usable address in the order of the operating system."""
    if family not in (socket.AF_UNSPEC, socket.AF_INET, socket.AF_INET6):
        raise ValueError('the "family" argument must be AF_UNSPEC, AF_INET or AF_INET6')
    infos = [(info[0], cast(_Sockaddr, info[4]))
             for info in socket.getaddrinfo(host, None, family, socket.SOCK_RAW)]
    # ipv4-mapped addresses are unreachable with icmpv6
    addrs = [info for info in infos
             if socket.inet_pton(info[0], info[1][0])[:12] != bytes(10) + b'\xff\xff']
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
    # bpf: x = the size of the ip header
    filter_load_offset = (0xb1, 0, 0, 0)
    # bpf: x += the size of the ip header of the original message
    filter_add_original = (
        (0x50, 0, 0, 8), (0x54, 0, 0, 0xf), (0x64, 0, 0, 2),  # a = the size
        (0x0c, 0, 0, 0), (0x07, 0, 0, 0))  # a += x, x = a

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
            csum += int.from_bytes(msg[i: i + 2], 'big')
        while csum >> 16:
            csum = (csum >> 16) + (csum & 0xffff)
        return (~csum & 0xffff).to_bytes(2, 'big')


class _ICMPv6:
    family = socket.AF_INET6
    proto = socket.IPPROTO_ICMPV6
    hop_limit_opt = (socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)
    recverr_opt = (socket.IPPROTO_IPV6, 25)  # IPV6_RECVERR on linux
    # where the address is in struct sockaddr_in6
    sockaddr_addr = slice(8, 24)
    # bpf: x = 0
    filter_load_offset = (0x01, 0, 0, 0)
    # bpf: x = 40, the size of the ip header without extension headers
    filter_add_original = ((0x01, 0, 0, 40),)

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
            return b'', b''
        return dgram[24:40], dgram[40:]

    @staticmethod
    def checksum(msg: bytes) -> bytes:
        # the kernel calculates it
        return b'\x00\x00'


_ICMP: TypeAlias = type[_ICMPv4] | type[_ICMPv6]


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
    # the default size is too small for the responses to 256 probes
    for size in (1 << 19, 1 << 18):
        try:
            if sk.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF) < size:
                sk.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, size)
            return
        except OSError:
            # larger than the limit of the system
            pass


def _attach_filter(sk: socket.socket, icmp: _ICMP, ident: bytes | bytearray,
                   serial: int) -> None:
    """Lets a raw socket on linux receive only the responses to one call.

    Otherwise those to parallel calls would fill the receive buffer.
    """
    # a classic bpf program: (code, jump if true, jump if false, operand)
    program = (
        icmp.filter_load_offset,  # x = the offset of the icmp message
        (0x50, 0, 0, 0),  # a = the icmp type, 1 byte at x
        # skips the next ones up to the jump if a is an echo reply
        (0x15, len(icmp.filter_add_original) + 2, 0, icmp.ECHO_REPLY[0]),
        *icmp.filter_add_original,
        # a = the identifier and the sequence number of the original message
        (0x40, 0, 0, 8 + 4),
        (0x05, 0, 0, 1),  # skips 1
        (0x40, 0, 0, 4),  # a = the ones of the echo reply
        (0x74, 0, 0, 8),  # a >>= 8, which removes the ttl and the probe number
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
    # removes what was received before the filter was attached
    while True:
        try:
            sk.recv(1)
        except OSError:
            break


class _Socket:
    SEND_ATTEMPTS = 1

    ident: bytes | bytearray

    def __init__(self, icmp: _ICMP, socket_type: socket.SocketKind) -> None:
        self.icmp = icmp
        self.sk = socket.socket(icmp.family, socket_type, icmp.proto)
        _expand_receive_buffer(self.sk)
        self.sk.setblocking(False)

    def close(self) -> None:
        self.sk.close()

    def set_hop_limit(self, hop_limit: int) -> None:
        self.sk.setsockopt(*self.icmp.hop_limit_opt, hop_limit)

    def send(self, msg: bytes, sockaddr: _Sockaddr) -> bool:
        """Returns False if the send buffer or the queue of the interface is full."""
        attempts = 0
        while True:
            try:
                self.sk.sendto(msg, sockaddr)
                return True
            except OSError as error:
                if (isinstance(error, BlockingIOError) or
                        error.errno == errno.ENOBUFS):
                    return False
                attempts += 1
                if attempts >= self.SEND_ATTEMPTS:
                    raise

    def receive(self, timeout: int | float) -> list[_Message] | None:
        """Waits and returns None if there was nothing to read."""
        try:
            return self._read()
        except BlockingIOError:
            # not before reading, because each system call can hand over the
            # interpreter to another thread for a long time
            if timeout > 0:
                if hasattr(select, 'poll'):
                    poll = select.poll()
                    poll.register(self.sk, select.POLLIN)
                    poll.poll(timeout * 1000)
                else:
                    # eventlet removes poll()
                    select.select([self.sk], [], [], timeout)
            return None
        except OSError:
            # the error of a previous probe
            return []

    def _read(self) -> list[_Message]:
        """Raises BlockingIOError if there is nothing to read."""
        raise NotImplementedError


class _RawSocket(_Socket):
    """Requires super user privileges or CAP_NET_RAW."""

    def __init__(self, icmp: _ICMP, ident: bytes | bytearray,
                 serial: int) -> None:
        super().__init__(icmp, socket.SOCK_RAW)
        self.ident = ident
        if sys.platform.startswith('linux'):
            _attach_filter(self.sk, icmp, ident, serial)

    def _read(self) -> list[_Message]:
        msg, sockaddr = self.sk.recvfrom(4096)
        addr = sockaddr[0]
        icmp_msg = self.icmp.strip_header(msg)
        icmp_type_code = icmp_msg[0:2]
        is_error, unreachable = _parse_error(self.icmp, icmp_type_code)
        if is_error:
            org_dst_ip, org_msg = self.icmp.parse_original(icmp_msg[8:])
            if org_msg[0:2] != self.icmp.ECHO_REQUEST:
                return []
            return [(addr, unreachable, org_dst_ip, org_msg)]
        if icmp_type_code == self.icmp.ECHO_REPLY:
            return [(addr, None, socket.inet_pton(self.icmp.family, addr), icmp_msg)]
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
    # when the error before it is dequeued. 256 probes cannot reach this number.
    SEND_ATTEMPTS = 1024

    def __init__(self, icmp: _ICMP, ident: bytes | bytearray | None) -> None:
        super().__init__(icmp, socket.SOCK_DGRAM)
        try:
            self.sk.setsockopt(*icmp.recverr_opt, 1)
            # otherwise sockets can share an identifier, and only one of them
            # receives the responses
            self.sk.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 0)
            self.sk.bind(('', int.from_bytes(ident or b'', 'big')))
            self.ident = self.sk.getsockname()[1].to_bytes(2, 'big')
        except BaseException:
            self.sk.close()
            raise

    def _read(self) -> list[_Message]:
        try:
            return self.__receive_error()
        except BlockingIOError:
            return self.__receive_reply()

    def __receive_error(self) -> list[_Message]:
        msg, ancdata, _, sockaddr = self.sk.recvmsg(4096, 512, self.MSG_ERRQUEUE)
        for level, option, data in ancdata:
            if (level, option) != self.icmp.recverr_opt:
                continue
            offender = data[self.EXTENDED_ERR.size:][self.icmp.sockaddr_addr]
            if len(offender) != len(socket.inet_pton(self.icmp.family, sockaddr[0])):
                continue
            _, origin, icmp_type, code, _, _, _ = self.EXTENDED_ERR.unpack_from(data)
            is_error, unreachable = _parse_error(self.icmp,
                                                 bytes((icmp_type, code)))
            if origin in self.ORIGINS and is_error:
                # the message is the original echo request, and the address
                # is its destination
                return [(socket.inet_ntop(self.icmp.family, offender),
                         unreachable, socket.inet_pton(self.icmp.family, sockaddr[0]),
                         msg)]
        return []

    def __receive_reply(self) -> list[_Message]:
        msg, sockaddr = self.sk.recvfrom(4096)
        if msg[0:2] != self.icmp.ECHO_REPLY:
            return []
        return [(sockaddr[0], None,
                 socket.inet_pton(self.icmp.family, sockaddr[0]), msg)]


def _open_socket(icmp: _ICMP, ident: bytes | bytearray | None,
                 serial: int) -> _Socket:
    default_ident = (os.getpid() & 0xffff).to_bytes(2, 'big')
    try:
        return _RawSocket(icmp, default_ident if ident is None else ident,
                          serial)
    except PermissionError as error:
        if not sys.platform.startswith('linux'):
            raise
        try:
            return _LinuxPingSocket(icmp, ident)
        except PermissionError:
            raise error


def _check_arguments(host: object, hop_limit: object, count: object,
                     timeout: object, ident: object) -> None:
    if not isinstance(host, str):
        raise TypeError('the "host" argument must be str type but ' +
                        type(host).__name__ + ' type was given')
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
        is_valid = False
    if not is_valid:
        raise ValueError('the "timeout" argument must be a finite number of 0 or more but ' +
                         str(timeout) + ' was given')
    if ident is not None:
        if not isinstance(ident, (bytes, bytearray)):
            raise TypeError('the "ident" argument must be bytes type or bytearray type but ' +
                            type(ident).__name__ + ' type was given')
        if len(ident) != 2:
            raise ValueError('the size of "ident" argument must be 2 bytes')


class traceroute:
    __ECHO_MSG = b'underway on nuclear power'

    # the upper byte of the sequence numbers. it tells apart the responses
    # to the calls of probe() in one process, which have the same identifier.
    __serial = itertools.count(os.urandom(1)[0])

    def __receive(self, sk: _Socket, host_ip: bytes, wait: int | float,
                  xmit_records: dict[bytes, float],
                  recv_records: dict[bytes, Response]) -> bool | None:
        """Returns whether a new response was read, or None if there was nothing."""
        messages = sk.receive(wait)
        if messages is None:
            return None
        recv_timestamp = time.monotonic()
        is_new = False
        for addr, unreachable, org_dst_ip, icmp_msg in messages:
            record = icmp_msg[6:8]
            if (org_dst_ip != host_ip or icmp_msg[4:6] != sk.ident or
                    record not in xmit_records or record in recv_records):
                continue
            recv_records[record] = Response(
                addr,
                recv_timestamp - xmit_records[record],
                socket.inet_pton(sk.icmp.family, addr) == host_ip,
                unreachable)
            is_new = True
        return is_new

    def __xmit_probes(self, sk: _Socket, sockaddr: _Sockaddr, host_ip: bytes,
                      hop_limit: int, count: int, serial: int,
                      timeout: int | float, xmit_records: dict[bytes, float],
                      recv_records: dict[bytes, Response]) -> None:
        # seconds to wait in total while the send buffer is full
        send_wait = max(0.5, timeout)
        for ttl in range(1, hop_limit + 1):
            sk.set_hop_limit(ttl)
            for seq in range(count):
                # ttl is up to 64 and count is up to 4
                record = bytes((serial, (ttl - 1) << 2 | seq))
                msg = sk.ident + record + self.__ECHO_MSG
                csum = sk.icmp.checksum(sk.icmp.ECHO_REQUEST + msg)
                msg = sk.icmp.ECHO_REQUEST + csum + msg
                while True:
                    timestamp = time.monotonic()
                    # gives up this probe in the end, but keeps the other results
                    if sk.send(msg, sockaddr) or send_wait <= 0:
                        break
                    self.__receive(sk, host_ip, 0.001, xmit_records, recv_records)
                    send_wait -= time.monotonic() - timestamp
                xmit_records[record] = timestamp
                # limited, because irrelevant messages can keep arriving
                for _ in range(100):
                    if self.__receive(sk, host_ip, 0, xmit_records,
                                      recv_records) is None:
                        break

    def __recv_responses(self, sk: _Socket, host_ip: bytes,
                         timeout: int | float, xmit_records: dict[bytes, float],
                         recv_records: dict[bytes, Response]) -> None:
        last = time.monotonic()
        late_reads = 0
        while len(recv_records) < len(xmit_records):
            wait = last + timeout - time.monotonic()
            if wait <= 0:
                # timed out, but reads what has already been received. limited,
                # because irrelevant messages can keep arriving
                late_reads += 1
                if late_reads > 4096:
                    break
            # poll() does not accept a very long time
            is_new = self.__receive(sk, host_ip, min(wait, 3600),
                                    xmit_records, recv_records)
            if is_new:
                last = time.monotonic()
            elif is_new is None and wait <= 0:
                break

    def probe(self,
              host: str,
              hop_limit: int = 8,
              count: int = 1,
              timeout: int | float = 1.0,
              ident: bytes | bytearray | None = None,
              family: int = socket.AF_UNSPEC,
              ) -> list[list[Response | None]]:
        _check_arguments(host, hop_limit, count, timeout, ident)
        family, sockaddr = resolve(host, family)
        icmp = _ICMPv6 if family == socket.AF_INET6 else _ICMPv4
        host_ip = socket.inet_pton(family, sockaddr[0])
        xmit_records: dict[bytes, float] = {}  # in order of transmission
        recv_records: dict[bytes, Response] = {}
        serial = next(self.__serial) & 0xff
        sk = _open_socket(icmp, ident, serial)
        try:
            self.__xmit_probes(sk, sockaddr, host_ip, hop_limit, count, serial,
                               timeout, xmit_records, recv_records)
            self.__recv_responses(sk, host_ip, timeout, xmit_records,
                                  recv_records)
        finally:
            sk.close()
        responses = [recv_records.get(record) for record in xmit_records]
        return [responses[i:i + count] for i in range(0, len(responses), count)]


def _last_hop_to_print(results: list[list[Response | None]]) -> int:
    """Returns the index of the last hop that shows something new.

    A router that rejects a probe also rejects all the later ones.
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


def _main() -> int:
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
        if len(sockaddr) == 4 and sockaddr[3]:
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
        if reached or (unreachable and ttl >= last_ttl):
            break

    return 0


def main() -> int:
    try:
        return _main()
    except KeyboardInterrupt:
        return 130


if __name__ == '__main__':
    sys.exit(main())
