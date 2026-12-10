#!/usr/bin/env python3
"""Configure a running wireguard-go interface over its UAPI socket.

wireguard-go exposes an abstract Unix socket at /var/run/wireguard/<iface>.sock
that accepts the same key/value protocol as the kernel's wg(8) userspace API.
This script reads a wg-quick style .conf file and applies it, so the benchmark
does not need the wg(8) binary (which we could not get to open files inside the
rootless container). It is only used by scripts/bench/compare.sh.
"""
import base64
import socket
import sys


def b64_to_hex(value):
    return base64.b64decode(value).hex()


def read_conf(path):
    iface, peers = {}, []
    cur = iface
    with open(path) as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("["):
                if line == "[Peer]":
                    cur = {}
                    peers.append(cur)
                else:
                    cur = iface
                continue
            key, _, value = line.partition("=")
            cur[key.strip().lower()] = value.strip()
    return iface, peers


def uapi(sock_path, lines):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(sock_path)
    s.sendall(("\n".join(lines) + "\n\n").encode())
    data = b""
    while True:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
        if data.endswith(b"\n\n"):
            break
    s.close()
    return data.decode()


def main():
    name, conf_path = sys.argv[1], sys.argv[2]
    iface, peers = read_conf(conf_path)
    lines = ["set=1", "replace_peers=true", "private_key=" + b64_to_hex(iface["privatekey"])]
    if "listenport" in iface:
        lines.append("listen_port=" + iface["listenport"])
    for peer in peers:
        lines.append("public_key=" + b64_to_hex(peer["publickey"]))
        if "endpoint" in peer:
            host, _, port = peer["endpoint"].rpartition(":")
            lines.append("endpoint=" + host + ":" + port)
        lines.append("replace_allowed_ips=true")
        for allowed in peer["allowedips"].split(","):
            lines.append("allowed_ip=" + allowed.strip())
        if "persistentkeepalive" in peer:
            lines.append("persistent_keepalive_interval=" + peer["persistentkeepalive"])
    resp = uapi("/var/run/wireguard/%s.sock" % name, lines)
    if "errno=0" not in resp:
        sys.stderr.write("uapi error: %r\n" % resp)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
