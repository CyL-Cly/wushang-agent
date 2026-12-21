"""Embedded panel archive helper. Run with /usr/bin/python3 -I -S."""
import gzip
import http.client
import ipaddress
import os
import socket
import ssl
import stat
import sys
import tarfile
import tempfile
import zipfile
from pathlib import Path
from urllib.parse import urlsplit


def parts(name, directory):
    if not name or name.startswith("/") or "\\" in name or "\0" in name:
        raise ValueError("invalid archive path")
    path = tuple(s for s in name.split("/") if s not in ("", "."))
    if ".." in path or len(path) > 100 or not path and not directory or path and ":" in path[0]:
        raise ValueError("unsafe archive path")
    return path


def copy_limited(src, out, remaining):
    while True:
        chunk = src.read(65536)
        if not chunk:
            return remaining
        remaining -= len(chunk)
        if remaining < 0:
            raise ValueError("size limit exceeded")
        out.write(chunk)


def stage(source, root):
    # Only create directories and ordinary files in a private scratch directory.
    budget = 8 << 30
    entries = []

    def add(name, directory, opener):
        nonlocal budget
        if len(entries) >= 50000:
            raise ValueError("too many archive entries")
        path = parts(name, directory)
        entries.append((path, directory))
        dest = root.joinpath(*path)
        if directory:
            dest.mkdir(parents=True, exist_ok=True)
        else:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with opener() as stream, dest.open("xb") as out:
                budget = copy_limited(stream, out, budget)

    lower = source.name.lower()
    if lower.endswith(".zip"):
        with zipfile.ZipFile(source) as archive:
            for item in archive.infolist():
                mode = stat.S_IFMT(item.external_attr >> 16)
                if mode not in (0, stat.S_IFDIR if item.is_dir() else stat.S_IFREG):
                    raise ValueError("unsupported ZIP member")
                add(item.orig_filename, item.is_dir(), lambda: archive.open(item))
    elif lower.endswith((".tar", ".tar.gz", ".tgz")):
        with tarfile.open(source, "r|*") as archive:
            for item in archive:
                if item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE) or item.sparse:
                    raise ValueError("unsupported TAR member")
                add(item.name, item.isdir(), lambda: archive.extractfile(item))
    elif lower.endswith(".gz"):
        add(source.stem, False, lambda: gzip.open(source))
    else:
        raise ValueError("unsupported archive")
    return entries


def open_dirs(parent, path):
    fd = os.dup(parent)
    try:
        for segment in path:
            try:
                os.mkdir(segment, 0o755, dir_fd=fd)
            except FileExistsError:
                pass
            child = os.open(segment, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        return fd
    except BaseException:
        os.close(fd)
        raise


def extract(source, target):
    if not target.is_absolute() or ".." in target.parts:
        raise ValueError("unsafe target")
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="ws-extract-") as scratch:
        root = Path(scratch)
        entries = stage(source, root)
        base = os.open("/", os.O_DIRECTORY)
        try:
            dest = open_dirs(base, target.parts[1:])
        finally:
            os.close(base)
        try:
            # Check for conflicts first, then reopen without following links.
            for publish in (False, True):
                for path, directory in entries:
                    fd = open_dirs(dest, path if directory else path[:-1])
                    try:
                        if directory:
                            continue
                        if not publish:
                            try:
                                os.stat(path[-1], dir_fd=fd, follow_symlinks=False)
                            except FileNotFoundError:
                                continue
                            raise FileExistsError("destination exists")
                        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
                        with root.joinpath(*path).open("rb") as src, \
                                os.fdopen(os.open(path[-1], flags, 0o644, dir_fd=fd), "wb") as out:
                            copy_limited(src, out, 8 << 30)
                    finally:
                        os.close(fd)
        finally:
            os.close(dest)


def public_address(value):
    ip = ipaddress.ip_address(value)
    if not ip.is_global or ip.is_multicast or str(ip) == "168.63.129.16":
        return False
    if ip.version == 6:
        return (ip in ipaddress.ip_network("2000::/3") and
                ip not in ipaddress.ip_network("2001::/23") and ip.sixtofour is None)
    return True


def download_module(url, output):
    parsed = urlsplit(url)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username is not None:
        raise ValueError("invalid module URL")
    port = parsed.port or 443
    addresses = socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
    if not addresses or not all(public_address(a[4][0]) for a in addresses):
        raise ValueError("private or reserved address")
    family, kind, protocol, _, addr = addresses[0]
    conn = http.client.HTTPSConnection(parsed.hostname, port, timeout=30)
    try:
        # Connect directly to the checked address and verify the original hostname.
        with socket.socket(family, kind, protocol) as sock:
            sock.settimeout(30)
            sock.connect(addr)
            conn.sock = ssl.create_default_context().wrap_socket(sock, server_hostname=parsed.hostname)
            conn.request("GET", parsed.path + ("?" + parsed.query if parsed.query else ""))
            response = conn.getresponse()
            if response.status != 200:
                raise ValueError("module download failed or redirected")
            with open(output, "xb") as out:
                copy_limited(response, out, 256 << 20)
    finally:
        conn.close()


if __name__ == "__main__":
    try:
        if sys.argv[1] == "download":
            download_module(sys.argv[2], sys.argv[3])
        else:
            extract(Path(sys.argv[2]), Path(sys.argv[3]))
    except Exception as exc:
        sys.exit("Archive operation failed: " + str(exc)[:256])
