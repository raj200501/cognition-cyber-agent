"""Exec helper that runs *inside* the fresh network namespace as root, then
brings loopback up, applies rlimits, drops to nobody and execs the payload.

usage: python3 -I jail.py '<limits-json>' -- cmd args...
"""
import fcntl
import json
import os
import resource
import socket
import struct
import sys

SIOCGIFFLAGS, SIOCSIFFLAGS, IFF_UP = 0x8913, 0x8914, 0x1
NOBODY = 65534


def lo_up():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        req = struct.pack("16sH22x", b"lo", 0)
        flags = struct.unpack("16sH22x", fcntl.ioctl(s, SIOCGIFFLAGS, req))[1]
        fcntl.ioctl(s, SIOCSIFFLAGS, struct.pack("16sH22x", b"lo", flags | IFF_UP))
    finally:
        s.close()


def main():
    limits = json.loads(sys.argv[1])
    assert sys.argv[2] == "--"
    cmd = sys.argv[3:]
    try:
        lo_up()
    except OSError as e:  # loopback stays down; SSRF canaries will fail loudly
        print(f"[jail] warning: could not bring lo up: {e}", file=sys.stderr)
    cpu = int(limits.get("cpu_s", 10))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 1))
    fs = int(limits.get("fsize_mb", 64)) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_FSIZE, (fs, fs))
    nf = int(limits.get("nofile", 512))
    resource.setrlimit(resource.RLIMIT_NOFILE, (nf, nf))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    mem = limits.get("mem_mb")
    if mem and not os.path.basename(cmd[0]).startswith("node"):
        b = int(mem) * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (b, b))
    os.setgroups([])
    os.setgid(NOBODY)
    os.setuid(NOBODY)
    os.execvp(cmd[0], cmd)


if __name__ == "__main__":
    main()
