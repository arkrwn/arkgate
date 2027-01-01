#!/usr/bin/env python3
"""Demo traffic for the live map of the admin web UI.

Two commands, no third party package, loopback only:

  live-map-demo.py geo OUT.mmdb
      Writes a small country database. It maps 24 blocks of 32 addresses in
      the three documentation ranges (192.0.2.0/24, 198.51.100.0/24 and
      203.0.113.0/24) to 24 countries. No real address is in it.

  live-map-demo.py drive --port PORT [--seconds N] [--rate R] [--seed S]
      Sends allowed and refused requests to a proxy listener on 127.0.0.1.
      The request says its client address in the header X-Demo-Client, so
      the proxy has to trust loopback as an ingress for that header:

          trust {
              ingress "demo" {
                  peer-cidrs "127.0.0.0/8"
                  client-ip header="X-Demo-Client"
              }
          }

      and the process file of the proxy has to name the database:

          geo country="country.mmdb" max_age=31536000

      The paths /deny, /reply, /trap and /watch are the ones that the sample
      policy of the local run refuses, answers, diverts and shadows. Change
      PATHS below for another policy. Without --seconds it runs until stopped.
"""

import argparse
import http.client
import random
import struct
import sys
import time

# Country, then the blocks of 32 addresses (index 0 to 23, three ranges of 8).
COUNTRIES = [
    "ID", "SG", "US", "BR", "DE", "FR", "GB", "IN", "JP", "AU", "ZA", "NG",
    "RU", "CN", "KR", "TR", "MX", "CA", "EG", "AR", "NL", "SE", "VN", "UA",
]
RANGES = [(192, 0, 2), (198, 51, 100), (203, 0, 113)]

# What each kind of request asks for, and how often.
PATHS = [("/", 62), ("/deny", 12), ("/reply", 8), ("/trap", 6), ("/watch", 6), ("/orders", 6)]
# A source that attacks a lot: the first countries here are noisy.
NOISY = {"RU": 5, "CN": 5, "BR": 3, "VN": 3, "UA": 2}


def block_address(index, host):
    base = RANGES[index // 8]
    return f"{base[0]}.{base[1]}.{base[2]}.{(index % 8) * 32 + host}"


# A MaxMind DB file, version 2.0, IPv4, 24 bit records. Written from the
# public format description.
def string(text):
    data = text.encode()
    return bytes([0x40 | len(data)]) + data


def uint(kind, value, size=None):
    data = value.to_bytes(size if size is not None else max(1, (value.bit_length() + 7) // 8), "big")
    return bytes([(kind << 5) | len(data)]) + data


def build(path):
    # A binary tree over the 32 bit of an address, with a block at each leaf.
    tree = [[None, None]]

    def node_for(prefix, length):
        at = 0
        for bit in range(length):
            side = (prefix >> (31 - bit)) & 1
            if tree[at][side] is None:
                tree.append([None, None])
                tree[at][side] = len(tree) - 1
            at = tree[at][side]
        return at

    leaves = []
    for index, code in enumerate(COUNTRIES):
        base = RANGES[index // 8]
        prefix = (base[0] << 24) | (base[1] << 16) | (base[2] << 8) | ((index % 8) * 32)
        # The parent of the leaf: 27 bits make a block of 32 addresses.
        parent = node_for(prefix, 26)
        side = (prefix >> 5) & 1
        leaves.append((parent, side, code))
    count = len(tree)
    data = b""
    offsets = {}
    for code in COUNTRIES:
        offsets[code] = len(data)
        data += bytes([0xE1]) + string("country") + bytes([0xE1]) + string("iso_code") + string(code)

    def record(value):
        return value.to_bytes(3, "big")

    for parent, side, code in leaves:
        tree[parent][side] = count + 16 + offsets[code]
    out = b""
    for left, right in tree:
        out += record(count if left is None else left) + record(count if right is None else right)
    out += b"\x00" * 16 + data + b"\xab\xcd\xefMaxMind.com"
    meta = bytes([0xE8])
    for key, value in [
        ("binary_format_major_version", uint(5, 2)),
        ("binary_format_minor_version", uint(5, 0, 1)),
        ("ip_version", uint(5, 4)),
        ("record_size", uint(5, 24)),
        ("node_count", uint(6, count, 4)),
    ]:
        meta += string(key) + value
    meta += string("description") + bytes([0xE1]) + string("en") + string("Synthetic demo")
    meta += string("database_type") + string("Demo-Country")
    meta += string("build_epoch") + bytes([0x08, 0x02]) + struct.pack(">Q", int(time.time()))
    out += meta
    with open(path, "wb") as handle:
        handle.write(out)
    print(f"wrote {path}: {count} nodes, {len(COUNTRIES)} countries, {len(out)} bytes")


def drive(port, seconds, rate, seed):
    rng = random.Random(seed)
    weights = [NOISY.get(code, 1) * (3 if code in ("US", "DE", "ID", "SG", "GB") else 1) for code in COUNTRIES]
    kinds, kind_weights = zip(*PATHS)
    end = time.time() + seconds if seconds else None
    sent = 0
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    started = time.time()
    while end is None or time.time() < end:
        index = rng.choices(range(len(COUNTRIES)), weights)[0]
        noisy = NOISY.get(COUNTRIES[index], 0)
        # Noisy countries send more refused requests.
        if noisy and rng.random() < 0.6:
            path = rng.choice(["/deny", "/deny", "/trap", "/reply", "/watch"])
        else:
            path = rng.choices(kinds, kind_weights)[0]
        client = block_address(index, rng.randrange(1, 31))
        method = "POST" if path == "/orders" else "GET"
        body = b'{"quantity": 5000}' if method == "POST" else None
        headers = {"X-Demo-Client": client, "Host": "shop.example.com", "Content-Type": "application/json"}
        try:
            connection.request(method, path, body=body, headers=headers)
            connection.getresponse().read()
        except (OSError, http.client.HTTPException):
            connection.close()
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        sent += 1
        # A little burstiness makes the arcs less regular.
        wait = rng.expovariate(rate) if rate else 0
        time.sleep(min(wait, 1.0))
    print(f"sent {sent} requests in {time.time() - started:.1f} s")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    geo = sub.add_parser("geo")
    geo.add_argument("out")
    run = sub.add_parser("drive")
    run.add_argument("--port", type=int, required=True)
    run.add_argument("--seconds", type=float, default=0)
    run.add_argument("--rate", type=float, default=20, help="requests a second on average")
    run.add_argument("--seed", type=int, default=7)
    args = parser.parse_args()
    if args.command == "geo":
        build(args.out)
    else:
        drive(args.port, args.seconds, args.rate, args.seed)


if __name__ == "__main__":
    sys.exit(main())
