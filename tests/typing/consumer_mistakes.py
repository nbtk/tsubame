"""Mistakes the installed package must catch. CI asserts the count."""
from tsubame import traceroute

tr = traceroute()

tr.probe(1)                                   # host is a str
tr.probe('127.0.0.1', hop_limit='8')          # hop_limit is an int
tr.probe('127.0.0.1', timeout=None)           # timeout is a number
tr.probe('127.0.0.1', ident='ab')             # ident is bytes
tr.probe('127.0.0.1')[0][0].unreachable       # the item can be None
tr.ping('127.0.0.1')                          # no such method
