# Changelog

## 1.0.0rc1

### Added

- Type hints. `Response`, the type of each result, can be imported from `tsubame`.

### Fixed

- `probe()` raises `TypeError` if `host` is not a `str`. `bytes` was accepted before.
- With `timeout=0`, responses that had already arrived could be lost if other threads were busy.
- `probe()` could hang or leave a thread running when it was interrupted with Ctrl-C. It no longer uses a thread.
- The command printed a traceback when it was interrupted with Ctrl-C.
- `probe()` lost results when `timeout` was an integer too large to convert to a float. It raises `ValueError` now.
- Responses could be lost on macOS when several calls of `probe()` ran in parallel, because the receive buffer was too small. Many parallel calls can still lose them.
- An ICMP error message about a packet other than an echo request, such as a UDP packet, could be recorded as the response to a probe packet with raw sockets.
- With raw sockets on Linux, responses could be lost when many calls of `probe()` ran in parallel. Their delays are also more accurate now, but can still be too long.
- The command could use IPv6 on macOS even with the `-4` option.
- `is_target` was `False` if the target itself sent a time exceeded message.
- The command failed on Linux when an IPv6 address other than a link-local one had a scope id.
- Some IPv6 addresses that start with `::ffff:` but are not IPv4-mapped, such as those in `::ffff:0:0:0/96`, were rejected as if they were.

## 0.9.1

### Incompatible changes

- Python 3.11 or later is required.
- Hosts with both IPv4 and IPv6 addresses are no longer always probed over IPv4. The first address in the order of the operating system is used, which is usually IPv6 where it is available. Specify `family=socket.AF_INET` or the `-4` option to use IPv4.
- `probe()` reports destination unreachable messages as results. They were `None` before.
- `timeout` must be a finite number of 0 or more. `None` is rejected because one missing response made `probe()` wait forever.
- `timeout` is measured from the last new response, or from the last transmission if it is later. Unrelated ICMP messages no longer extend it.
- The command exits with 2 instead of 1 when its arguments are wrong.

### Added

- IPv6 support, including link-local addresses with a scope id such as `fe80::1%eth0`.
- The `family` argument of `probe()`, and the `-4` and `-6` options of the command.
- The `unreachable` attribute of each result, such as `!H`. The command prints it after the delay.
- The `-w` option of the command to change the time to wait for the next response.
- Execution without privileges on Linux, if allowed by the `net.ipv4.ping_group_range` sysctl parameter.
- Automated tests.

### Fixed

- Unrelated ICMP messages could end receiving early and lose results.
- Truncated time exceeded messages could stop the receiver and lose results.
- Duplicate responses overwrote the delay.
- Responses could be lost when many probes were sent at once, because the receive buffer was too small.
- The receiver thread kept running for a while after a transmission error.
- The IPv4 checksum was wrong on big-endian machines.
- The command could print hops beyond the target.
- Late responses to a previous `probe()` in the same process could be recorded with a wrong delay, or raise a `negative rtt` error. A clock adjustment could raise it, too.
- Parallel calls of `probe()` to the same target in the same process could mix up their responses unless `ident` was set.
- All results were lost when sending was blocked for longer than `timeout`, or when one `ENOBUFS` error occurred. Now only the probes that could not be sent are lost.
- `timeout=0` lost responses that had already been received.
