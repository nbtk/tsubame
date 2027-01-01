import contextlib
import copy
import ctypes
import errno
import gc
import io
import itertools
import json
import os
import pickle
import select
import signal
import socket
import struct
import sys
import threading
import time
import types
import unittest
import weakref
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))

import tsubame

# the class hides the module of the same name in the package
module = sys.modules['tsubame.traceroute']

TARGETS = {socket.AF_INET: '192.0.2.99', socket.AF_INET6: '2001:db8::99'}
ROUTERS = {socket.AF_INET: '192.0.2.1', socket.AF_INET6: '2001:db8::1'}


def poll_seconds(timeout):
    assert timeout < 1 << 31, 'timeout is too large'
    # a negative timeout means forever. a second is enough to fail the tests.
    return 1 if timeout < 0 else timeout / 1000


class FakeSocket:
    """A raw icmp socket. on_send(sk, probe) decides what is received."""

    def __init__(self, on_send, family):
        self.on_send = on_send
        self.v6 = family == socket.AF_INET6
        self.family = family
        self.target = TARGETS[family]
        self.router = ROUTERS[family]
        self.queue = []
        self.cond = threading.Condition()
        self.timeout = None
        self.hop_limit = None
        self.blocked_until = 0
        self.ip_options = b''
        self.filter = None
        self.closed = False

    def setblocking(self, blocking):
        self.timeout = None if blocking else 0

    def register(self, sk, events):
        assert events == select.POLLIN

    def poll(self, timeout):
        with self.cond:
            return self.cond.wait_for(lambda: self.queue, poll_seconds(timeout))

    def getsockopt(self, level, option):
        return 1 << 20

    def setsockopt(self, level, option, value):
        if (level, option) == (socket.SOL_SOCKET, 26):  # SO_ATTACH_FILTER
            size, addr = struct.unpack('@HP', value)
            self.filter = list(struct.iter_unpack(
                '=HBBI', ctypes.string_at(addr, size * 8)))
            # the kernel rejects a program that does not end with ret
            assert self.filter[-1][0] == 0x06
        else:
            self.hop_limit = value

    def close(self):
        self.closed = True

    def accepts(self, msg):
        # runs the classic bpf program like the kernel
        a = x = pc = 0
        while True:
            code, jt, jf, k = self.filter[pc]
            pc += 1
            if code in (0x40, 0x50):  # ld [x + k], ldb [x + k]
                size = 4 if code == 0x40 else 1
                if x + k + size > len(msg):
                    return False
                a = int.from_bytes(msg[x + k:x + k + size], 'big')
            elif code == 0xb1:  # ldxb 4 * ([k] & 0xf)
                if k >= len(msg):
                    return False
                x = (msg[k] & 0xf) * 4
            elif code == 0x01:  # ldx #k
                x = k
            elif code == 0x74:  # rsh #k
                a >>= k
            elif code == 0x64:  # lsh #k
                a <<= k
            elif code == 0x54:  # and #k
                a &= k
            elif code == 0x0c:  # add x
                a += x
            elif code == 0x07:  # tax
                x = a
            elif code == 0x15:  # jeq #k, jt, jf
                pc += jt if a == k else jf
            elif code == 0x05:  # ja k
                pc += k
            elif code == 0x06:  # ret #k
                return k >= len(msg)
            else:
                raise AssertionError('unknown code %#x' % code)

    def sendto(self, msg, sockaddr):
        padded = msg + bytes(len(msg) % 2)
        words = struct.unpack('!%dH' % (len(padded) // 2), padded)
        assert sockaddr[1] == 0
        assert msg[:2] == (b'\x80\x00' if self.v6 else b'\x08\x00')
        assert self.v6 or sum(words) % 0xffff == 0, 'bad checksum'
        assert self.timeout == 0
        self.sockaddr = sockaddr
        if time.monotonic() < self.blocked_until:
            raise BlockingIOError(errno.EAGAIN, 'full')
        self.on_send(self, msg)

    def recv(self, size):
        return self.recvfrom(size)[0]

    def recvfrom(self, size):
        assert self.timeout == 0
        with self.cond:
            if not self.queue:
                raise BlockingIOError(errno.EAGAIN, 'non-blocking')
            msg, sockaddr = self.queue.pop(0)
            return msg[:size], sockaddr

    def ip_header(self, dst, proto=None):
        packed = socket.inet_pton(self.family, dst)
        if self.v6:
            return (b'\x60' + bytes(5) + bytes((proto or 58,)) + bytes(17) +
                    packed)
        return b'\x45' + bytes(8) + bytes((proto or 1,)) + bytes(6) + packed

    def receive(self, icmp_msg, addr):
        if not self.v6:
            icmp_msg = (bytes((0x45 + len(self.ip_options) // 4,)) +
                        self.ip_header(addr)[1:] + self.ip_options + icmp_msg)
        if self.filter and not self.accepts(icmp_msg):
            return
        with self.cond:
            self.queue.append((icmp_msg, (addr, 0)))
            self.cond.notify()

    def reply(self, probe):
        self.receive((b'\x81\x00' if self.v6 else b'\x00\x00') + probe[2:],
                     self.target)

    def exceed(self, original):
        self.receive((b'\x03\x00' if self.v6 else b'\x0b\x00') + bytes(6) +
                     original, self.router)

    def reject(self, probe, code, addr):
        self.receive(bytes((1 if self.v6 else 3, code)) + bytes(6) +
                     self.ip_header(self.target) + probe, addr)


class ProbeTest(unittest.TestCase):
    def probe(self, family, on_send, hop_limit=4, count=1, timeout=0.3,
              ident=None, platform='darwin'):
        sk = FakeSocket(on_send, family)
        proto = (socket.IPPROTO_ICMPV6 if family == socket.AF_INET6
                 else socket.IPPROTO_ICMP)

        def open_socket(*args):
            self.assertEqual(args, (family, socket.SOCK_RAW, proto))
            return sk

        with mock.patch.object(module.socket, 'socket', open_socket), \
                mock.patch.object(module.select, 'poll', lambda: sk), \
                mock.patch.object(module.sys, 'platform', platform):
            return tsubame.traceroute().probe(TARGETS[family], hop_limit,
                                              count, timeout, ident)

    def assert_all_answered(self, results):
        self.assertNotIn(None, [x for hop in results for x in hop])

    def test_route(self):
        def on_send(sk, probe):
            if sk.hop_limit < 3:
                # routers may return only 8 bytes of the probe
                sk.exceed(sk.ip_header(sk.target) + probe[:8])
            else:
                sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send, count=2)
                self.assertEqual([[(x[0], x[2], x.unreachable) for x in hop]
                                  for hop in results],
                                 [[(ROUTERS[family], False, None)] * 2] * 2 +
                                 [[(TARGETS[family], True, None)] * 2] * 2)

    def test_results_are_in_order_of_transmission(self):
        def on_send(sk, probe):
            if probe[7] & 3 == 0:
                first[:] = [probe]
            else:
                sk.reply(probe)
                if sk.hop_limit < 4:
                    sk.exceed(sk.ip_header(sk.target) + first[0])

        for family in TARGETS:
            with self.subTest(family=family):
                first = []
                results = self.probe(family, on_send, count=2)
                self.assertEqual([[x and x[2] for x in hop] for hop in results],
                                 [[False, True]] * 3 + [[None, True]])

    def test_ip_options(self):
        def on_send(sk, probe):
            sk.ip_options = bytes(4)
            sk.reply(probe)

        for platform in ('linux', 'darwin'):
            with self.subTest(platform=platform):
                self.assert_all_answered(self.probe(
                    socket.AF_INET, on_send, platform=platform))

    def test_ip_options_of_probes(self):
        # the kernel can add them
        def on_send(sk, probe):
            sk.ip_options = bytes(8)
            header = b'\x46' + sk.ip_header(sk.target)[1:] + bytes(4)
            other = bytearray(probe)
            other[6] ^= 1
            sk.exceed(header + other)
            self.assertEqual(len(sk.queue), 0 if sk.filter else 1)
            sk.exceed(header + probe[:8])

        for platform in ('linux', 'darwin'):
            with self.subTest(platform=platform):
                self.assert_all_answered(self.probe(
                    socket.AF_INET, on_send, platform=platform))

    def test_without_poll(self):
        # such as with eventlet
        def on_send(sk, probe):
            threading.Timer(0.05, sk.reply, (probe,)).start()

        def wait(rlist, wlist, xlist, timeout):
            self.assertEqual((rlist, wlist, xlist), ([sk], [], []))
            sk.poll(timeout * 1000)

        sk = FakeSocket(on_send, socket.AF_INET)
        with mock.patch.object(module.socket, 'socket', lambda *args: sk), \
                mock.patch.object(module, 'select',
                                  types.SimpleNamespace(select=wait)):
            self.assert_all_answered(
                tsubame.traceroute().probe(TARGETS[socket.AF_INET]))

    def test_receive_buffer_is_expanded(self):
        options = {}
        setsockopt = FakeSocket.setsockopt

        def record(sk, level, option, value):
            options[level, option] = value
            setsockopt(sk, level, option, value)

        # the default size of macos
        with mock.patch.object(FakeSocket, 'getsockopt', lambda *args: 8192), \
                mock.patch.object(FakeSocket, 'setsockopt', record):
            self.probe(socket.AF_INET, lambda sk, probe: sk.reply(probe))
        self.assertGreaterEqual(
            options[socket.SOL_SOCKET, socket.SO_RCVBUF], 1 << 19)

    def test_receive_buffer_is_limited(self):
        # macos raises an error if the size is larger than kern.ipc.maxsockbuf
        setsockopt = FakeSocket.setsockopt

        def limited(sk, level, option, value):
            if (level, option) == (socket.SOL_SOCKET, socket.SO_RCVBUF):
                if value > limit:
                    raise OSError(errno.ENOBUFS, 'too large')
                sizes.append(value)
            else:
                setsockopt(sk, level, option, value)

        for limit, expected in ((300000, [1 << 18]), (8192, [])):
            sizes = []
            with self.subTest(limit=limit), \
                    mock.patch.object(FakeSocket, 'getsockopt',
                                      lambda *args: 8192), \
                    mock.patch.object(FakeSocket, 'setsockopt', limited):
                self.assert_all_answered(self.probe(
                    socket.AF_INET, lambda sk, probe: sk.reply(probe)))
                self.assertEqual(sizes, expected)

    def test_clock_adjustment(self):
        clock = itertools.count(10 ** 9, -3600)
        with mock.patch.object(module.time, 'time', lambda: next(clock)):
            results = self.probe(socket.AF_INET,
                                 lambda sk, probe: sk.reply(probe))
        for hop in results:
            self.assertTrue(0 <= hop[0][1] < 1)

    def test_defaults(self):
        self.assertEqual(tsubame.traceroute.probe.__defaults__,
                         (8, 1, 1.0, None, socket.AF_UNSPEC))

    def test_destination_unreachable(self):
        for family in TARGETS:
            with self.subTest(family=family):
                codes = [1, 200] if family == socket.AF_INET else [3, 200]
                for addr in (ROUTERS[family], TARGETS[family]):
                    def on_send(sk, probe):
                        sk.reject(probe, codes[probe[7] & 3], addr)

                    results = self.probe(family, on_send, count=2)
                    self.assertEqual(
                        [[(x[0], x[2], x.unreachable) for x in hop]
                         for hop in results],
                        [[(addr, addr == TARGETS[family], '!H'),
                          (addr, addr == TARGETS[family], '!<200>')]] * 4)

    def test_filter_on_linux(self):
        def on_send(sk, probe):
            original = sk.ip_header(sk.target) + probe
            sk.receive(probe, sk.target)
            sk.receive(b'\x87\x00' + bytes(22), sk.router)
            for i in (4, 5, 6):
                other = bytearray(probe)
                other[i] ^= 1
                sk.reply(bytes(other))
                sk.exceed(sk.ip_header(sk.target) + bytes(other))
            for size in range(len(original) - len(probe) + 8):
                sk.exceed(original[:size])
            self.assertEqual(sk.queue, [])
            with sk.cond:
                if sk.hop_limit == 1:
                    sk.exceed(original)
                elif sk.hop_limit == 2:
                    sk.reject(probe, 1, sk.router)
                else:
                    sk.reply(probe)
                self.assertEqual(len(sk.queue), 1)

        for family in TARGETS:
            with self.subTest(family=family):
                for ident in (None, b'\xab\xcd', bytearray(b'\0\1')):
                    results = self.probe(family, on_send, ident=ident,
                                         platform='linux')
                    self.assertEqual(
                        [(x.unreachable, x[2]) for hop in results for x in hop],
                        [(None, False), ('!X' if family == socket.AF_INET6 else
                                         '!H', False), (None, True), (None, True)])

    def test_messages_before_filter_are_removed(self):
        for family in TARGETS:
            with self.subTest(family=family):
                icmp = module._ICMPv6 if family == socket.AF_INET6 else module._ICMPv4
                sk = FakeSocket(None, family)
                sk.setblocking(False)
                for _ in range(3):
                    sk.reply(bytes(33))
                self.assertEqual(len(sk.queue), 3)
                module._attach_filter(sk, icmp, b'\0\1', 2)
                self.assertEqual(sk.queue, [])

    def test_filter_is_optional(self):
        setsockopt = FakeSocket.setsockopt

        def not_supported(sk, level, option, value):
            if (level, option) == (socket.SOL_SOCKET, 26):
                raise OSError(errno.ENOPROTOOPT, 'not supported')
            setsockopt(sk, level, option, value)

        with mock.patch.object(FakeSocket, 'setsockopt', not_supported):
            self.assert_all_answered(self.probe(
                socket.AF_INET, lambda sk, probe: sk.reply(probe),
                platform='linux'))

    def test_time_exceeded_from_target(self):
        def on_send(sk, probe):
            sk.router = sk.target
            sk.exceed(sk.ip_header(sk.target) + probe)

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send)
                self.assertEqual([(hop[0][2], hop[0].unreachable)
                                  for hop in results], [(True, None)] * 4)

    def test_arguments_are_checked_before_resolving(self):
        with mock.patch.object(module, 'resolve') as resolve, \
                self.assertRaises(ValueError):
            tsubame.traceroute().probe('host', hop_limit=65)
        resolve.assert_not_called()

    def test_link_local_target_with_scope_id(self):
        def on_send(sk, probe):
            # the kernel needs the scope id to choose the interface
            self.assertEqual(sk.sockaddr, ('fe80::99', 0, 0, 1))
            sk.target = 'fe80::99'
            sk.reject(probe, 1, 'fe80::99')

        with mock.patch.object(module, 'resolve', lambda host, family: (
                socket.AF_INET6, ('fe80::99', 0, 0, 1))):
            results = self.probe(socket.AF_INET6, on_send)
        self.assertEqual([(hop[0][2], hop[0].unreachable) for hop in results],
                         [(True, '!X')] * 4)

    def test_truncated_icmp_header(self):
        def on_send(sk, probe):
            for size in range(4):
                sk.receive(bytes((1 if sk.v6 else 3, 1, 0))[:size], sk.router)
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                self.assert_all_answered(self.probe(family, on_send))

    def test_ident(self):
        default = (os.getpid() & 0xffff).to_bytes(2, 'big')
        for ident, expected in ((None, default), (b'\xab\xcd', b'\xab\xcd')):
            idents = set()

            def on_send(sk, probe):
                idents.add(probe[4:6])
                sk.reply(probe)

            with self.subTest(ident=ident):
                self.probe(socket.AF_INET, on_send, ident=ident)
                self.assertEqual(idents, {expected})

    def test_irrelevant_messages_do_not_count(self):
        def on_send(sk, probe):
            for _ in range(5):
                sk.receive(b'\x87\x00' + bytes(22), sk.router)
                sk.receive(probe, sk.target)
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                self.assert_all_answered(self.probe(family, on_send))

    def test_truncated_time_exceeded(self):
        def on_send(sk, probe):
            original = sk.ip_header(sk.target) + probe
            for size in range(len(original) - len(probe) + 8):
                sk.exceed(original[:size])
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send)
                self.assert_all_answered(results)
                self.assertTrue(all(hop[0][2] for hop in results))

    def test_duplicates_do_not_extend_timeout(self):
        for family in TARGETS:
            with self.subTest(family=family):
                stop = threading.Event()
                threads = []

                def repeat(sk, probe):
                    while not stop.is_set():
                        sk.reply(probe)
                        stop.wait(0.05)

                def on_send(sk, probe):
                    if sk.hop_limit == 1:
                        threads.append(threading.Thread(target=repeat,
                                                        args=(sk, probe)))
                        threads[0].start()

                # stops the duplicates anyway so that a failure does not hang
                timer = threading.Timer(3, stop.set)
                timer.start()
                start = time.monotonic()
                results = self.probe(family, on_send)
                elapsed = time.monotonic() - start
                timer.cancel()
                stop.set()
                threads[0].join()
                self.assertLess(elapsed, 1.5)
                self.assertLess(results[0][0][1], 0.2)
                self.assertEqual(results[1:], [[None]] * 3)

    def test_response_before_transmission_is_ignored(self):
        def on_send(sk, probe):
            if sk.hop_limit == 1:
                sk.reply(probe[:7] + bytes((probe[7] + 4,)) + probe[8:])
                sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send)
                self.assertIsNotNone(results[0][0])
                self.assertEqual(results[1:], [[None]] * 3)

    def test_response_before_send_returns(self):
        def on_send(sk, probe):
            sk.reply(probe)
            time.sleep(0.05)

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send)
                self.assert_all_answered(results)
                self.assertGreaterEqual(results[0][0][1], 0.05)

    def test_late_responses_to_previous_call_are_ignored(self):
        for family in TARGETS:
            with self.subTest(family=family):
                for ident in (None, b'\xab\xcd'):
                    late = []
                    self.probe(family, lambda sk, probe: late.append(probe),
                               timeout=0, ident=ident)
                    self.assertEqual(len(late), 4)

                    def on_send(sk, probe):
                        if sk.hop_limit == 4:
                            for x in late:
                                sk.reply(x)

                    results = self.probe(family, on_send, ident=ident)
                    self.assertEqual(results, [[None]] * 4)

    def test_one_hop(self):
        self.assertEqual(len(self.probe(
            socket.AF_INET, lambda sk, probe: sk.reply(probe), hop_limit=1)), 1)

    def test_serial_wraps_around(self):
        with mock.patch.object(tsubame.traceroute, '_traceroute__serial',
                               itertools.count(255)):
            for _ in range(2):
                self.assert_all_answered(self.probe(
                    socket.AF_INET, lambda sk, probe: sk.reply(probe)))

    def test_all_probes_are_distinguished(self):
        probes = set()

        def on_send(sk, probe):
            self.assertEqual(sk.hop_limit, (len(probes) // 4) + 1)
            probes.add(probe[6:8])
            sk.exceed(sk.ip_header(sk.target) + probe)

        start = time.monotonic()
        results = self.probe(socket.AF_INET, on_send, hop_limit=64, count=4)
        # does not wait after each probe
        self.assertLess(time.monotonic() - start, 1.5)
        self.assertEqual(len(probes), 256)
        self.assertEqual([len(hop) for hop in results], [4] * 64)
        self.assert_all_answered(results)

    def test_responses_to_others_are_ignored(self):
        def other_ident(sk, probe):
            sk.reply(probe[:4] + bytes(x ^ 1 for x in probe[4:6]) + probe[6:])

        def other_source(sk, probe):
            sk.target = sk.router
            sk.reply(probe)

        def other_destination(sk, probe):
            sk.exceed(sk.ip_header(sk.router) + probe)

        def other_protocol(sk, probe):
            # udp, whose source port, length and checksum look like the type,
            # the identifier and the sequence number
            sk.exceed(sk.ip_header(sk.target, socket.IPPROTO_UDP) + probe)

        def own_request(sk, probe):
            sk.receive(probe, sk.target)

        def other_type(sk, probe):
            # an echo reply from this host
            sk.exceed(sk.ip_header(sk.target) +
                      (b'\x81\x00' if sk.v6 else b'\x00\x00') + probe[2:])

        for family in TARGETS:
            with self.subTest(family=family):
                for on_send in (other_ident, other_source, other_destination,
                                other_protocol, own_request, other_type):
                    with self.subTest(on_send=on_send.__name__):
                        results = self.probe(family, on_send, timeout=0.05)
                        self.assertEqual(results, [[None]] * 4)

    def test_parallel_calls(self):
        class Poller:
            def register(self, sk, events):
                self.poll = sk.poll

        calls = 4
        for family, platform in ((socket.AF_INET, 'linux'),
                                 (socket.AF_INET6, 'darwin')):
            sockets = []
            numbers = itertools.count(1)
            barrier = threading.Barrier(calls)
            results = []

            def on_send(sk, probe):
                if sk.hop_limit == 1:
                    barrier.wait(5)
                # raw sockets receive the responses to all the calls
                for x in sockets:
                    x.receive((b'\x03\x00' if sk.v6 else b'\x0b\x00') +
                              bytes(6) + sk.ip_header(sk.target) + probe,
                              sk.router)

            def open_socket(*args):
                sk = FakeSocket(on_send, family)
                sk.router += str(next(numbers))
                sockets.append(sk)
                return sk

            def call():
                results.append(tsubame.traceroute().probe(TARGETS[family], 64))

            with self.subTest(family=family), \
                    mock.patch.object(module.socket, 'socket', open_socket), \
                    mock.patch.object(module.select, 'poll', Poller), \
                    mock.patch.object(module.sys, 'platform', platform):
                threads = [threading.Thread(target=call) for _ in range(calls)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                self.assertCountEqual(
                    [{x and x[0] for hop in result for x in hop}
                     for result in results],
                    [{sk.router} for sk in sockets])

    def test_new_responses_extend_timeout(self):
        def on_send(sk, probe):
            if sk.hop_limit < 4:
                threading.Timer(sk.hop_limit * 0.4, sk.reply, (probe,)).start()

        for family in TARGETS:
            with self.subTest(family=family):
                start = time.monotonic()
                results = self.probe(family, on_send, timeout=1)
                self.assertLess(time.monotonic() - start, 3.5)
                self.assert_all_answered(results[:3])

    def test_send_buffer_is_full_for_a_while(self):
        def on_send(sk, probe):
            if sk.hop_limit == 1:
                sk.blocked_until = time.monotonic() + blocked
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                # the time to wait is the timeout, or 0.5 seconds if it is longer
                for blocked, timeout in ((0.3, 0), (0.3, 1), (0.7, 1)):
                    with self.subTest(blocked=blocked, timeout=timeout):
                        results = self.probe(family, on_send, timeout=timeout)
                        self.assert_all_answered(results)
                        self.assertLess(results[1][0][1], 0.1)

    def test_send_buffer_is_always_full(self):
        def on_send(sk, probe):
            sk.blocked_until = float('inf')
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                start = time.monotonic()
                results = self.probe(family, on_send)
                self.assertLess(time.monotonic() - start, 1.5)
                self.assertIsNotNone(results[0][0])
                self.assertEqual(results[1:], [[None]] * 3)

    def test_interface_queue_is_full_once(self):
        def on_send(sk, probe):
            if not errors:
                errors.append(OSError(errno.ENOBUFS, 'full'))
                raise errors[0]
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                errors = []
                self.assert_all_answered(self.probe(family, on_send))

    def test_zero_timeout_reads_all_received(self):
        for family in TARGETS:
            with self.subTest(family=family):
                late = []

                def on_send(sk, probe):
                    late.append(probe)
                    if len(late) == 256:
                        for _ in range(5):
                            sk.receive(b'\x87\x00' + bytes(22), sk.router)
                        for x in late:
                            sk.reply(x)

                results = self.probe(family, on_send, hop_limit=64, count=4,
                                     timeout=0)
                self.assert_all_answered(results)

    def test_zero_timeout_with_slow_reading(self):
        def slow(sk, size, recvfrom=FakeSocket.recvfrom):
            time.sleep(0.001)
            return recvfrom(sk, size)

        def on_send(sk, probe):
            probes.append(probe)
            if len(probes) == 256:
                for x in probes:
                    sk.reply(x)

        probes = []
        with mock.patch.object(FakeSocket, 'recvfrom', slow):
            self.assert_all_answered(self.probe(
                socket.AF_INET, on_send, hop_limit=64, count=4, timeout=0))

    def test_irrelevant_messages_do_not_prolong_receiving(self):
        class Flood(list):
            def __bool__(self):
                # ends anyway so that a failure does not hang
                return time.monotonic() < start + 3

            def pop(self, index):
                return bytes(28), ('192.0.2.1', 0)

        def on_send(sk, probe):
            sk.queue = Flood()

        start = time.monotonic()
        self.probe(socket.AF_INET, on_send, timeout=0.1)
        self.assertLess(time.monotonic() - start, 1)

    def test_transmission_error(self):
        def on_send(sk, probe):
            sockets.append(sk)
            if len(sockets) == failing:
                raise OSError(errno.EHOSTUNREACH, 'no route to host')

        for family, failing in itertools.product(TARGETS, (1, 3)):
            with self.subTest(family=family, failing=failing):
                sockets = []
                with self.assertRaisesRegex(OSError, 'no route to host'):
                    self.probe(family, on_send, timeout=2)
                self.assertTrue(sockets[0].closed)

    def test_interrupt(self):
        def on_send(sk, probe):
            sockets.append(sk)
            if sk.hop_limit == 4:
                signal.setitimer(signal.ITIMER_REAL, 0.05)

        self.addCleanup(signal.signal, signal.SIGALRM, signal.signal(
            signal.SIGALRM, signal.default_int_handler))
        self.addCleanup(signal.setitimer, signal.ITIMER_REAL, 0)
        sockets = []
        with self.assertRaises(KeyboardInterrupt):
            self.probe(socket.AF_INET, on_send, timeout=5)
        self.assertTrue(sockets[0].closed)

    def test_delay_does_not_include_later_transmission(self):
        def on_send(sk, probe):
            if sk.hop_limit > 1:
                time.sleep(0.1)
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send)
                self.assertLess(results[0][0][1], 0.1)

    def test_delay_while_send_buffer_is_full(self):
        def on_send(sk, probe):
            if sk.hop_limit == 1:
                sk.blocked_until = time.monotonic() + 0.4
                threading.Timer(0.1, sk.reply, (probe,)).start()

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send)
                self.assertLess(results[0][0][1], 0.4)

    def test_waiting_responses_are_read_without_poll(self):
        with mock.patch.object(FakeSocket, 'poll', side_effect=AssertionError):
            self.assert_all_answered(self.probe(
                socket.AF_INET, lambda sk, probe: sk.reply(probe)))

    def test_very_long_timeout(self):
        def on_send(sk, probe):
            threading.Timer(0.05, sk.reply, (probe,)).start()

        self.assert_all_answered(self.probe(socket.AF_INET, on_send,
                                            timeout=1e300))

    def test_late_response_within_timeout(self):
        def on_send(sk, probe):
            if sk.hop_limit == 4:
                threading.Timer(0.35, sk.reply, (probe,)).start()

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send, timeout=1)
                self.assertIsNotNone(results[3][0])
                self.assertGreater(results[3][0][1], 0.3)
                self.assertLess(results[3][0][1], 2)

    def test_transmission_longer_than_timeout(self):
        def on_send(sk, probe):
            time.sleep(0.05)
            sk.reply(probe)

        for family in TARGETS:
            with self.subTest(family=family):
                for timeout in (0.02, 0.1):
                    results = self.probe(family, on_send, timeout=timeout)
                    self.assert_all_answered(results)

    def test_timeout_starts_after_last_transmission(self):
        def on_send(sk, probe):
            if sk.hop_limit < 4:
                time.sleep(0.25)
            else:
                threading.Timer(0.1, sk.reply, (probe,)).start()

        for family in TARGETS:
            with self.subTest(family=family):
                results = self.probe(family, on_send, timeout=0.5)
                self.assertIsNotNone(results[3][0])

    def test_zero_timeout(self):
        def on_send(sk, probe):
            time.sleep(0.02)
            if sk.hop_limit < 4:
                sk.reply(probe)
            sent.append(time.monotonic())

        for family in TARGETS:
            with self.subTest(family=family):
                sent = []
                results = self.probe(family, on_send, timeout=0)
                self.assertLess(time.monotonic() - sent[-1], 0.5)
                self.assert_all_answered(results[:3])
                self.assertEqual(results[3], [None])

    def test_ends_when_all_are_answered(self):
        for family in TARGETS:
            with self.subTest(family=family):
                start = time.monotonic()
                self.assert_all_answered(self.probe(
                    family, lambda sk, probe: sk.reply(probe), timeout=10))
                self.assertLess(time.monotonic() - start, 5)

    def test_invalid_arguments(self):
        for kwargs, error in (({'hop_limit': 0}, ValueError),
                              ({'hop_limit': 65}, ValueError),
                              ({'hop_limit': 8.0}, TypeError),
                              ({'count': 0}, ValueError),
                              ({'count': 5}, ValueError),
                              ({'count': '1'}, TypeError),
                              ({'ident': b'\0'}, ValueError),
                              ({'ident': b'\0\0\0'}, ValueError),
                              ({'ident': 'ab'}, TypeError)):
            with self.subTest(**kwargs), self.assertRaises(error):
                self.probe(socket.AF_INET, lambda sk, probe: sk.reply(probe),
                           **kwargs)

    def test_invalid_host(self):
        for host in (None, 1, b'127.0.0.1'):
            with self.subTest(host=host), self.assertRaises(TypeError):
                tsubame.traceroute().probe(host)

    def test_invalid_family(self):
        with self.assertRaises(ValueError):
            tsubame.traceroute().probe('127.0.0.1', family=99)

    def test_family(self):
        for family in TARGETS:
            with self.subTest(family=family):
                with mock.patch.object(module, 'resolve',
                                       side_effect=OSError('x')) as resolve, \
                        self.assertRaises(OSError):
                    tsubame.traceroute().probe('host', family=family)
                self.assertEqual(resolve.call_args[0], ('host', family))

    def test_invalid_timeout(self):
        for timeout, error in ((None, TypeError), ('1', TypeError),
                               (-1, ValueError), (float('nan'), ValueError),
                               (float('inf'), ValueError),
                               (10 ** 400, ValueError)):
            with self.subTest(timeout=timeout), self.assertRaises(error):
                self.probe(socket.AF_INET, lambda sk, probe: sk.reply(probe),
                           timeout=timeout)


class FakePingSocket:
    """A linux icmp datagram socket. route(ttl) returns the router or None."""
    MSG_ERRQUEUE = 0x2000

    def __init__(self, family, route, send_errors=(), bind_error=None):
        self.family = family
        self.v6 = family == socket.AF_INET6
        self.route = route
        self.send_errors = list(send_errors)
        self.bind_error = bind_error
        self.options = {}
        self.errors = []
        self.replies = []
        self.pending = False
        self.cond = threading.Condition()
        self.port = None
        self.closed = False
        self.blocking = True

    @property
    def recverr(self):
        return self.options.get((41, 25) if self.v6 else (0, 11))

    def getsockopt(self, level, option):
        return self.options.get((level, option), 212992)

    def setsockopt(self, level, option, value):
        self.options[level, option] = value

    def setblocking(self, blocking):
        self.blocking = blocking

    def bind(self, sockaddr):
        # the kernel allows sockets to share an identifier by default
        assert self.options[socket.SOL_SOCKET, socket.SO_REUSEADDR] == 0
        if self.bind_error:
            raise self.bind_error
        self.port = sockaddr[1] or 0x1234

    def getsockname(self):
        return '', self.port

    def close(self):
        self.closed = True

    def register(self, sk, events):
        assert events == select.POLLIN

    def poll(self, timeout):
        with self.cond:
            return self.cond.wait_for(
                lambda: self.errors or self.replies or self.pending,
                poll_seconds(timeout))

    def raise_pending(self):
        # the kernel reports the error of a previous probe once
        if self.pending:
            self.pending = False
            raise OSError(errno.EHOSTUNREACH, 'pending error')

    def sendto(self, msg, sockaddr):
        assert not self.blocking
        if self.send_errors:
            raise self.send_errors.pop(0)
        hop_limit = self.options[(41, socket.IPV6_UNICAST_HOPS) if self.v6
                                 else (0, socket.IP_TTL)]
        router = self.route(hop_limit)
        with self.cond:
            self.raise_pending()
            # the kernel overwrites the identifier
            msg = msg[:4] + self.port.to_bytes(2, 'big') + msg[6:]
            if router is None:
                echo_reply = b'\x81\x00' if self.v6 else b'\x00\x00'
                self.replies.append((echo_reply + msg[2:], sockaddr))
            elif self.recverr:
                self.errors.append(self.error(msg, sockaddr, router))
                self.pending = True
            self.cond.notify()

    def error(self, msg, sockaddr, router, icmp_type=None, code=0):
        if icmp_type is None:
            icmp_type = 3 if self.v6 else 11
        data = struct.pack('=IBBBBII', 113, 3 if self.v6 else 2, icmp_type,
                           code, 0, 0, 0)
        data += bytes(8 if self.v6 else 4)
        data += socket.inet_pton(self.family, router) + bytes(8)
        option = (41, 25) if self.v6 else (0, 11)
        return msg, [option + (data,)], 0, sockaddr

    def recvmsg(self, size, ancsize, flags):
        assert flags == self.MSG_ERRQUEUE and not self.blocking
        # the kernel truncates the control data if the buffer is too small
        assert ancsize >= socket.CMSG_SPACE(44)
        with self.cond:
            if not self.errors:
                raise BlockingIOError(errno.EAGAIN, 'no error')
            msg, *others = self.errors.pop(0)
            self.pending = bool(self.errors)
            return msg[:size], *others

    def recvfrom(self, size):
        assert not self.blocking
        with self.cond:
            self.raise_pending()
            if not self.replies:
                raise BlockingIOError(errno.EAGAIN, 'no message')
            msg, sockaddr = self.replies.pop(0)
            return msg[:size], sockaddr


class UnprivilegedTest(unittest.TestCase):
    def probe(self, family, fake, platform='linux', dgram_error=None,
              raw_error=PermissionError('raw'), **kwargs):
        def open_socket(f, socket_type, proto):
            self.assertEqual(f, family)
            if socket_type == socket.SOCK_RAW:
                raise raw_error
            if dgram_error:
                raise dgram_error
            return fake

        with mock.patch.object(module.socket, 'socket', open_socket), \
                mock.patch.object(module.select, 'poll', lambda: fake), \
                mock.patch.object(module.sys, 'platform', platform):
            return tsubame.traceroute().probe(TARGETS[family], 4, 2, 0.3,
                                              **kwargs)

    def assert_all_answered(self, results):
        self.assertNotIn(None, [x for hop in results for x in hop])

    def test_route(self):
        for family in TARGETS:
            with self.subTest(family=family):
                router = ROUTERS[family]
                fake = FakePingSocket(family,
                                      lambda ttl: router if ttl < 3 else None)
                results = self.probe(family, fake)
                self.assertEqual(
                    [[(x[0], x[2], x.unreachable) for x in hop]
                     for hop in results],
                    [[(router, False, None)] * 2] * 2 +
                    [[(TARGETS[family], True, None)] * 2] * 2)
                self.assertTrue(fake.closed)

    def test_socket_options(self):
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None)
        self.probe(socket.AF_INET, fake)
        self.assertGreater(
            fake.options[socket.SOL_SOCKET, socket.SO_RCVBUF], 212992)

    def test_ident(self):
        for ident, port in ((None, 0x1234), (b'\0\0', 0x1234),
                            (b'\xab\xcd', 0xabcd)):
            with self.subTest(ident=ident):
                fake = FakePingSocket(socket.AF_INET, lambda ttl: None)
                results = self.probe(socket.AF_INET, fake, ident=ident)
                self.assertEqual(fake.port, port)
                self.assert_all_answered(results)

    def test_ident_in_use(self):
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None,
                              bind_error=OSError(errno.EADDRINUSE, 'in use'))
        with self.assertRaisesRegex(OSError, 'in use'):
            self.probe(socket.AF_INET, fake, ident=b'\xab\xcd')
        self.assertTrue(fake.closed)

    def test_destination_unreachable(self):
        for family, icmp_type, code in ((socket.AF_INET, 3, 13),
                                        (socket.AF_INET6, 1, 1)):
            with self.subTest(family=family):
                router = ROUTERS[family]
                fake = FakePingSocket(family, lambda ttl: router)
                error = fake.error
                fake.error = lambda *args: error(*args, icmp_type=icmp_type,
                                                 code=code)
                results = self.probe(family, fake)
                self.assertEqual([[(x[0], x[2], x.unreachable) for x in hop]
                                  for hop in results],
                                 [[(router, False, '!X')] * 2] * 4)

    def test_other_errors_are_ignored(self):
        for family in TARGETS:
            with self.subTest(family=family):
                fake = FakePingSocket(
                    family, lambda ttl: ROUTERS[family] if ttl < 3 else None)
                error = fake.error
                # source quench, or parameter problem
                fake.error = lambda *args: error(*args, icmp_type=4)
                results = self.probe(family, fake)
                self.assertEqual(results[:2], [[None] * 2] * 2)
                self.assert_all_answered(results[2:])

    def test_errors_of_previous_probes(self):
        # each of 256 probes can make sendto() fail twice
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None,
                              [OSError(errno.EHOSTUNREACH, 'pending')] * 512)
        self.assert_all_answered(self.probe(socket.AF_INET, fake))

    def test_errors_arrive_together(self):
        for family in TARGETS:
            with self.subTest(family=family):
                fake = FakePingSocket(family, lambda ttl: ROUTERS[family])
                held = []

                def sendto(*args, send=fake.sendto):
                    send(*args)
                    held.append(fake.errors.pop())
                    fake.pending = len(held) == 8
                    if fake.pending:
                        fake.errors += held

                fake.sendto = sendto
                self.assert_all_answered(self.probe(family, fake))

    def test_waiting_does_not_spin(self):
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None)
        fake.sendto = lambda msg, sockaddr: None
        with mock.patch.object(fake, 'recvfrom', wraps=fake.recvfrom) as recvfrom:
            self.assertEqual(self.probe(socket.AF_INET, fake), [[None] * 2] * 4)
        self.assertLess(recvfrom.call_count, 50)

    def test_error_is_reported_after_its_message_was_read(self):
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None)

        def sendto(*args, send=fake.sendto):
            send(*args)
            fake.pending = True

        fake.sendto = sendto
        self.assert_all_answered(self.probe(socket.AF_INET, fake))

    def test_permanent_send_error(self):
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None,
                              [OSError(errno.EACCES, 'denied')] * 10000)
        with self.assertRaisesRegex(OSError, 'denied'):
            self.probe(socket.AF_INET, fake)
        self.assertTrue(fake.closed)

    def test_send_buffer_is_full_for_a_while(self):
        for number in (errno.EAGAIN, errno.ENOBUFS):
            with self.subTest(errno=errno.errorcode[number]):
                fake = FakePingSocket(socket.AF_INET, lambda ttl: None)
                end = time.monotonic() + 0.3

                def sendto(*args, send=fake.sendto):
                    if time.monotonic() < end:
                        raise OSError(number, 'full')
                    send(*args)

                fake.sendto = sendto
                results = self.probe(socket.AF_INET, fake)
                self.assert_all_answered(results)
                # the time to wait is not a part of the delay
                self.assertLess(results[0][0][1], 0.2)

    def test_send_buffer_is_always_full(self):
        fake = FakePingSocket(socket.AF_INET, lambda ttl: None)

        def sendto(msg, sockaddr, send=fake.sendto):
            if fake.options[0, socket.IP_TTL] > 1:
                raise BlockingIOError(errno.EAGAIN, 'full')
            send(msg, sockaddr)

        fake.sendto = sendto
        start = time.monotonic()
        results = self.probe(socket.AF_INET, fake)
        self.assertLess(time.monotonic() - start, 2)
        self.assert_all_answered(results[:1])
        self.assertEqual(results[1:], [[None] * 2] * 3)

    def test_nothing_is_kept_after_the_call(self):
        def call():
            fake = FakePingSocket(socket.AF_INET, lambda ttl: None)
            self.assert_all_answered(self.probe(socket.AF_INET, fake,
                                                raw_error=PermissionError))
            return weakref.ref(fake)

        gc.disable()
        try:
            self.assertIsNone(call()())
        finally:
            gc.enable()

    def test_not_permitted(self):
        for platform, dgram_error in (('linux', PermissionError('dgram')),
                                      ('darwin', None)):
            with self.subTest(platform=platform), \
                    self.assertRaisesRegex(PermissionError, 'raw'):
                self.probe(socket.AF_INET, None, platform, dgram_error)

    def test_other_raw_socket_errors_do_not_fall_back(self):
        fake = FakePingSocket(socket.AF_INET6, lambda ttl: None)
        with self.assertRaisesRegex(OSError, 'unsupported'):
            self.probe(socket.AF_INET6, fake,
                       raw_error=OSError(errno.EAFNOSUPPORT, 'unsupported'))


class HelperTest(unittest.TestCase):
    def test_checksum(self):
        for msg, expected in (('0001f203f4f5f6f7', '220d'),  # from rfc 1071
                              ('000102', 'fdfe'),  # of an odd size
                              ('ffffffff0001', 'fffe')):  # carries twice
            with self.subTest(msg=msg):
                self.assertEqual(
                    module._ICMPv4.checksum(bytes.fromhex(msg)).hex(), expected)

    def test_resolve(self):
        def info(family, addr):
            scope = (0, 7) if family == socket.AF_INET6 else ()
            return family, socket.SOCK_RAW, 0, '', (addr, 0, *scope)

        v4 = info(socket.AF_INET, '192.0.2.1')
        v6 = info(socket.AF_INET6, '2001:db8::1')
        mapped = info(socket.AF_INET6, '::ffff:192.0.2.1')
        with mock.patch.object(module.socket, 'getaddrinfo') as getaddrinfo:
            getaddrinfo.return_value = [v6, v4]
            self.assertEqual(module.resolve('host'), (v6[0], v6[4]))
            getaddrinfo.return_value = [v4, v6]
            self.assertEqual(module.resolve('host'), (v4[0], v4[4]))
            getaddrinfo.return_value = [mapped, v4]
            self.assertEqual(module.resolve('host'), (v4[0], v4[4]))
            # not ipv4-mapped, though it looks similar
            other = info(socket.AF_INET6, '::ffff:0:192.0.2.1')
            getaddrinfo.return_value = [other, v4]
            self.assertEqual(module.resolve('host'), (other[0], other[4]))
            getaddrinfo.return_value = [mapped]
            with self.assertRaises(OSError):
                module.resolve('192.0.2.1', socket.AF_INET6)
            self.assertEqual(getaddrinfo.call_args[0][2], socket.AF_INET6)
            getaddrinfo.side_effect = socket.gaierror
            with self.assertRaises(socket.gaierror):
                module.resolve('host')


class ResponseTest(unittest.TestCase):
    def test_notation(self):
        def notations(icmp, icmp_type, codes):
            return [module._parse_error(icmp, bytes((icmp_type, code)))
                    for code in codes]

        self.assertEqual(
            notations(module._ICMPv4, 3, range(17)),
            [(True, x) for x in ('!N', '!H', '!P', '!<3>', '!F', '!S', '!N',
                                 '!H', '!N', '!X', '!X', '!N', '!H', '!X',
                                 '!V', '!C', '!<16>')])
        self.assertEqual(
            notations(module._ICMPv6, 1, range(8)),
            [(True, x) for x in ('!N', '!X', '!H', '!H', '!<4>', '!<5>',
                                 '!<6>', '!<7>')])
        # only code 0 of time exceeded is about the hop limit
        self.assertEqual(notations(module._ICMPv4, 11, range(2)),
                         [(True, None), (False, None)])
        self.assertEqual(notations(module._ICMPv6, 3, range(2)),
                         [(True, None), (False, None)])

    def test_compatible_with_tuple(self):
        response = module.Response('192.0.2.1', 0.001, False, '!H')
        addr, delay, is_target = response
        self.assertEqual(response, (addr, delay, is_target))
        self.assertEqual(len(response), 3)
        for function in (hash, repr, json.dumps):
            self.assertEqual(function(response),
                             function((addr, delay, is_target)))
        for x in (copy.copy(response), copy.deepcopy(response),
                  *(pickle.loads(pickle.dumps(response, protocol))
                    for protocol in range(2, pickle.HIGHEST_PROTOCOL + 1))):
            self.assertEqual((x, x.unreachable), (response, '!H'))


class MainTest(unittest.TestCase):
    def main(self, results, *args):
        target = TARGETS[socket.AF_INET]
        out = io.StringIO()
        with mock.patch.object(module.traceroute, 'probe',
                               return_value=results) as self.probe, \
                mock.patch.object(sys, 'argv', ['tsubame', *args, target]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(module.main(), 0)
        self.header, *lines = out.getvalue().splitlines()
        return lines

    def test_stops_at_target_even_if_router_answers_last(self):
        target = module.Response(TARGETS[socket.AF_INET], 0.001, True)
        router = module.Response(ROUTERS[socket.AF_INET], 0.001, False)
        lines = self.main([[target, router], [target, target]])
        self.assertFalse([x for x in lines if x.startswith(' 2 ')])

    def test_family_options(self):
        for args, family in (((), socket.AF_UNSPEC), (('-4',), socket.AF_INET),
                             (('-6',), socket.AF_INET6)):
            with mock.patch.object(module, 'resolve', return_value=(
                    socket.AF_INET, (TARGETS[socket.AF_INET], 0))) as resolve:
                self.main([[None]], *args)
            self.assertEqual(resolve.call_args[0][1], family)
            self.assertEqual(self.probe.call_args[1],
                             {'family': socket.AF_INET})

    def test_both_family_options(self):
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as raised:
            self.main([[None]], '-4', '-6')
        self.assertEqual(raised.exception.code, 2)

    def test_invalid_host_name(self):
        err = io.StringIO()
        with mock.patch.object(sys, 'argv', ['tsubame', 'a..b']), \
                contextlib.redirect_stderr(err):
            self.assertEqual(module.main(), 1)
        self.assertIn('could not resolve', err.getvalue())

    def test_ipv6_without_scope_id(self):
        with mock.patch.object(module, 'resolve', return_value=(
                socket.AF_INET6, ('2001:db8::99', 0, 0, 0))):
            self.main([[None]])
        self.assertEqual(self.probe.call_args[0][0], '2001:db8::99')

    def test_scope_id_is_kept(self):
        with mock.patch.object(module, 'resolve', return_value=(
                socket.AF_INET6, ('fe80::1', 0, 0, 7))), \
                mock.patch.object(module.socket, 'if_indextoname',
                                  {7: 'eth7'}.get):
            self.main([[None]])
        # linux accepts the names only for link-local addresses
        self.assertEqual(self.probe.call_args[0][0], 'fe80::1%7')
        self.assertEqual(
            self.header, 'traceroute to 192.0.2.99 (fe80::1%eth7), 32 hops max')

    def test_timeout_option(self):
        for args, timeout in (((), 1.0), (('-w', '2.5'), 2.5), (('-w', '0'), 0)):
            self.main([[None]], *args)
            self.assertEqual(self.probe.call_args[0][3], timeout)
        for value in ('-1', 'nan', 'inf', 'x'):
            err = io.StringIO()
            with self.subTest(value=value), \
                    contextlib.redirect_stderr(err), \
                    self.assertRaises(SystemExit) as raised:
                self.main([[None]], '-w' + value)
            self.assertEqual(raised.exception.code, 2)
            self.assertIn('must be a finite number', err.getvalue())

    def test_prints_all_rejecting_addresses(self):
        router = module.Response('192.0.2.1', 0.001, False, '!H')
        other = module.Response('192.0.2.2', 0.001, False, '!X')
        target = module.Response(TARGETS[socket.AF_INET], 0.001, True, '!X')
        for last in (other, target):
            lines = self.main([[router, None], [router, None], [router, last],
                               [router, last], [router, last]])
            self.assertEqual([x[:2] for x in lines if x[:2].strip()],
                             [' 1', ' 2', ' 3'])
            self.assertIn(last[0], '\n'.join(lines))

    def test_output(self):
        def res(addr, ms):
            return module.Response(addr, ms / 1000, False)

        a, b = '192.0.2.1', '192.0.2.2'
        self.assertEqual(
            self.main([[res(a, 1), res(a, 2), res(a, 3)], [None] * 3,
                       [res(a, 1), None, res(b, 1.146)]]),
            [' 1  192.0.2.1  1.000 ms  2.000 ms  3.000 ms',
             ' 2  * * *',
             ' 3  192.0.2.1  1.000 ms',
             '    *',
             '    192.0.2.2  1.146 ms'])
        self.assertEqual(self.probe.call_args[0][1:3], (32, 3))

    def test_prints_all_hops_if_target_does_not_answer(self):
        router = module.Response(ROUTERS[socket.AF_INET], 0.001, False)
        self.assertEqual(self.main([[router], [None], [None]]),
                         [' 1  192.0.2.1  1.000 ms', ' 2  *', ' 3  *'])

    def test_errors(self):
        for name, message in (('resolve', 'could not resolve the target host: x'),
                              ('traceroute', 'an error occurred while sending '
                                             'probe packets: x')):
            out, err = io.StringIO(), io.StringIO()
            with self.subTest(name=name), \
                    mock.patch.object(module, name, side_effect=OSError('x')), \
                    mock.patch.object(sys, 'argv', ['tsubame', '192.0.2.99']), \
                    contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(err):
                self.assertEqual(module.main(), 1)
                self.assertIn(message, err.getvalue())

    def test_interrupt(self):
        for name in ('resolve', 'traceroute'):
            with self.subTest(name=name), \
                    mock.patch.object(module, name,
                                      side_effect=KeyboardInterrupt), \
                    mock.patch.object(sys, 'argv', ['tsubame', '192.0.2.99']), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(module.main(), 130)

    def test_stops_at_unreachable(self):
        router = module.Response('192.0.2.1', 0.001, False)
        rejected = module.Response('192.0.2.2', 0.001, False, '!H')
        self.assertEqual(self.main([[router], [rejected], [rejected], [None]]),
                         [' 1  192.0.2.1  1.000 ms',
                          ' 2  192.0.2.2  1.000 ms !H'])
        # another path goes further
        self.assertEqual(self.main([[rejected], [None], [router], [rejected]]),
                         [' 1  192.0.2.2  1.000 ms !H',
                          ' 2  *',
                          ' 3  192.0.2.1  1.000 ms'])


if __name__ == '__main__':
    unittest.main()
