"""What a caller must be able to type-check against the installed package."""
import socket

from tsubame import Response, traceroute

tr = traceroute()
results: list[list[Response | None]] = tr.probe(
    '127.0.0.1', hop_limit=8, count=1, timeout=1, ident=b'\x00\x01',
    family=socket.AF_INET)

for hop in results:
    for item in hop:
        if item is None:
            continue
        addr: str
        delay: float
        is_target: bool
        addr, delay, is_target = item
        reason: str | None = item.unreachable
