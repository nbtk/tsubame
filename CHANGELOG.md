# Changelog

## 0.9.1

### Fixed

- With super user privileges, `probe()` failed and lost all results when sending was blocked for more than 0.1 seconds, regardless of `timeout`. This was introduced in 0.9.0. Now only the probes that could not be sent are lost.
- With super user privileges, one `ENOBUFS` error on transmission lost all results.
- Late responses to a previous `probe()` in the same process could be taken for the responses to the current one, with a wrong delay. In rare cases, they could still raise a `negative rtt` error.
- Parallel calls of `probe()` to the same target in the same process could mix up their responses unless `ident` was set.
- `timeout=0` discarded responses that had already been received.

### Changed

- Without privileges on Linux, sending waits for a full send buffer for `timeout` or 0.5 seconds in total, whichever is longer. It was always 0.5 seconds.

## 0.9.0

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
- Late responses to a previous `probe()`, or a clock adjustment, could raise a `negative rtt` error.
- Responses could be lost when many probes were sent at once, because the receive buffer was too small.
- The receiver thread kept running for a while after a transmission error.
- The IPv4 checksum was wrong on big-endian machines.
- The command could print hops beyond the target.
