[![Downloads](https://static.pepy.tech/personalized-badge/tsubame?period=total&units=none&left_color=grey&right_color=blue&left_text=Downloads)](https://pepy.tech/project/tsubame)

# Overview

This is a traceroute module written in Python. The module sends speculative probe packets and gets the results immediately. ICMP echo requests over IPv4 and IPv6 are supported as probe packets.

# Installation

Python 3.11 or later is required. With an older version, `pip` installs an old release that lacks many of the features described here. If `python3 --version` shows an older version, use the command of a newer one, such as `python3.13`, instead of `python3` below.

```
$ sudo python3 -m venv /opt/tsubame
$ sudo /opt/tsubame/bin/pip install tsubame
$ sudo mkdir -p /usr/local/bin
$ sudo ln -s /opt/tsubame/bin/tsubame /usr/local/bin/tsubame
```

A virtual environment is used because many distributions do not allow `pip` to install packages for the system Python interpreter. Debian and Ubuntu need the `python3-venv` package to create it. If `sudo` does not find the `tsubame` command, as on RHEL, run `sudo /opt/tsubame/bin/tsubame` instead.

To use the module in your program, run `pip install tsubame` in the virtual environment of the program instead.

# Usage
## Permission
You need to have super user privileges or set CAP_NET_RAW capability to the Python interpreter binary.

On Linux, neither is needed if the `net.ipv4.ping_group_range` sysctl parameter includes one of your groups, which many distributions allow by default. It applies to both IPv4 and IPv6. Without privileges, `tsubame` uses ICMP datagram sockets instead of raw sockets automatically.

## Programming Interface
```python
import socket
from tsubame import traceroute

host = 'example.com'
tr = traceroute()

results = tr.probe(host, hop_limit=8, count=1, timeout=1.0, ident=None,
                   family=socket.AF_UNSPEC)
```

### host

A target host name string or an IP address string.

### hop_limit

Maximum number of hops. It must be an integer from 1 to 64.

### count

The number of probe packets for each hop. It must be an integer from 1 to 4.

### timeout

Seconds to wait for the next response. It must be a finite number of 0 or more. Waiting ends when all probe packets are answered, or when no new response arrives for this period after the last probe packet is sent. If the send buffer is full, sending waits for this period or 0.5 seconds in total, whichever is longer, and the probe packets that could not be sent are treated as unanswered.

### ident

Identifier for parallel execution. The size must be 2 bytes. By default, the lower 16 bits of the PID will be set. Calls of `probe()` in the same process can share a value, because they are also distinguished by the sequence numbers, unless `probe()` is called more than 256 times while responses to the first of them can still arrive. A unique value must be set for each process. When running without privileges on Linux, the kernel chooses an unused value by default or if `b'\x00\x00'` is given, and an error is raised if the given value is used by another ICMP datagram socket. Therefore, parallel calls cannot share a given value there, even in the same process. Raw sockets that use the same value are not detected.

On systems other than Linux, every raw socket receives the responses to all the parallel calls, so some of them can be lost, or `delay_sec` can be too long, when many calls run at once. On any system, `delay_sec` includes the time for which the receiving thread waits for the other threads of the process.

### family

Address family. `socket.AF_INET` for IPv4 or `socket.AF_INET6` for IPv6. By default (`socket.AF_UNSPEC`), the first address of the host in the order of the operating system is used. If the host has both, IPv6 usually comes first where it is available. Specify the family if your program depends on it.

## Result Structure

### Nested structure
```python
[
   [ first_probe, second_probe, ..., nth_probe ], # hop 1
   [ first_probe, second_probe, ..., nth_probe ], # hop 2
...
   [ first_probe, second_probe, ..., nth_probe ], # hop n
]
```

The list always has `hop_limit` hops. It includes the hops after the target, and the target usually answers those probes, too. The first hop that has an item whose `is_target` is `True` is the distance to the target.

###  Each result item

If received a response,
```
(from_addr, delay_sec, is_target)
```
e.g.
```
('192.168.1.1', 0.0011992454528808594, False)
```

The item also has the `unreachable` attribute. It is `None`, or one of the following strings if the response is a destination unreachable message. They follow the notation of the `traceroute` command on Linux, except that port unreachable is also reported.

| `unreachable` | Meaning |
| --- | --- |
| `!N` | Network unreachable, or no route |
| `!H` | Host unreachable, address unreachable, or beyond scope of source address |
| `!P` | Protocol unreachable |
| `!F` | Fragmentation needed |
| `!S` | Source route failed |
| `!X` | Administratively prohibited |
| `!V` | Host precedence violation |
| `!C` | Precedence cutoff in effect |
| `!<code>` | Other ICMP codes in angle brackets, such as `!<3>` (IPv4) and `!<4>` (IPv6) for port unreachable |

`is_target` is `True` if the target itself sent the message.

Its type is `tsubame.Response`, and `probe()` returns `list[list[Response | None]]`. The item is compatible with a tuple of the three items above, so `unreachable` is not included in comparison, hashing, `repr()` or JSON. Refer to the attribute to distinguish the reasons.

else
```
None
```

# Example

## Simple traceroute command
You can use it as a traceroute command as follows.
```
$ sudo tsubame example.com
traceroute to example.com (93.184.216.34), 32 hops max
 1  192.168.1.1  1.146 ms  1.374 ms  1.616 ms
 2  * * *
 3  * * *
 4  * * *
 5  * * *
 6  111.87.3.234  118.376 ms  118.503 ms  119.928 ms
 7  62.115.180.213  123.618 ms  123.894 ms  125.392 ms
 8  62.115.155.89  120.319 ms  121.756 ms  122.066 ms
 9  152.195.85.133  121.776 ms  123.551 ms  123.544 ms
10  93.184.216.34  127.130 ms  127.199 ms  129.053 ms
```

If a destination unreachable message is received, the string in the table above is printed after the delay.
```
 3  192.0.2.1  1.146 ms !H  1.374 ms !H  1.616 ms !H
```

Routers limit the rate of these messages, so some of them can be missing. If the hops just before it are `*`, the router may actually be at one of those hops.

Some networks that share an IPv4 address among users, such as the ones with MAP-E (v6 Plus in Japan), may not return the ICMP errors about ICMP probe packets. If the hops on the way are `*` only over IPv4, try the `-6` option.

Use the `-w` option to change the time to wait for the next response, which is 1 second by default. A router usually takes about 3 seconds to report that a host on its network does not exist, so a longer time is needed to see it.
```
$ sudo tsubame -w 5 example.com
```

Use the `-4` or `-6` option to specify the IP version. By default, it follows the address order of the operating system.
```
$ sudo tsubame -6 example.com
```
