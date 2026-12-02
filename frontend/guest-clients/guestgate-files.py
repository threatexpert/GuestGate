"""GuestGate file client. Run in a terminal: python3 guestgate-files.py [--folder PATH]"""
import argparse
import contextlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import sys
import tempfile

CHUNK = 512 * 1024
FRAME = 128 * 1024
DEFAULT_GATEWAY = '' # session gateway
DEFAULT_PORT = 0 # session port
DEFAULT_TOKEN = '' # session token


def link(info):
    return stat.S_ISLNK(info.st_mode) or bool(getattr(info, "st_file_attributes", 0) & 0x400)


def integer(value, limit):
    if type(value) is not int or not 0 <= value <= limit:
        raise ValueError("Invalid size or offset")
    return value


class Files:
    def __init__(self, root):
        self.root = root
        self.transfers = {}
        self.pages = {}
        self.staged = set()

    def path(self, raw, allow_root=False):
        if raw == "" and allow_root:
            return self.root
        if not isinstance(raw, str) or not raw or len(raw) > 4096:
            raise ValueError("Invalid relative path")
        path = self.root
        for part in raw.split("/"):
            if part in ("", ".", "..") or "\0" in part:
                raise ValueError("Invalid path component")
            if os.name == "nt" and (any(c in '\\:<>"|?*' or ord(c) < 32 for c in part)
                                    or part.endswith((" ", ".")) or re.fullmatch(
                                        r"(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9¹²³])",
                                        part.split(".", 1)[0].rstrip().upper())):
                raise ValueError("Invalid Windows path component")
            path = path / part
            if path in self.staged:
                raise ValueError("Upload is in progress")
            try:
                info = path.lstat()
            except FileNotFoundError:
                continue
            if link(info):
                raise ValueError("Symbolic links and reparse points cannot be opened")
        return path

    def page(self, request):
        raw = request.get("path", "")
        path = self.path(raw, allow_root=True)
        token = request.get("cursor", "")
        if token:
            folder, entries = self.pages.pop(token)
            if folder != path:
                entries.close()
                raise ValueError("Directory cursor does not match")
        else:
            entries = os.scandir(path)
        result = []
        try:
            for entry in entries:
                if Path(entry.path) in self.staged:
                    continue
                # Names must round-trip through the portable UTF-8 wire path.
                if any(c in ":\\" or ord(c) < 32 or 127 <= ord(c) <= 159 for c in entry.name):
                    continue
                try:
                    entry.name.encode("utf-8")
                except UnicodeEncodeError:
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                kind = ("link" if link(info) else "dir" if stat.S_ISDIR(info.st_mode)
                        else "file" if stat.S_ISREG(info.st_mode) else "other")
                result.append(dict(name=entry.name, kind=kind,
                                   size=info.st_size if kind == "file" else 0, modified=int(info.st_mtime)))
                if len(result) == 64:
                    if len(self.pages) >= 8:
                        _, old = self.pages.pop(next(iter(self.pages)))
                        old.close()
                    token = secrets.token_hex(12)
                    self.pages[token] = path, entries
                    return dict(entries=result, cursor=token)
        except BaseException:
            entries.close()
            raise
        entries.close()
        return dict(entries=result, cursor="")

    def release(self, key):
        state = self.transfers.pop(key)
        try:
            state["file"].close()
        finally:
            if "temp" in state:
                self.staged.discard(state["temp"])
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(state["temp"])

    def close(self):
        for key in list(self.transfers):
            with contextlib.suppress(OSError):
                self.release(key)
        for _, entries in self.pages.values():
            entries.close()

    def request(self, r, upload):
        op = r["op"]
        if op == "list":
            return self.page(r)
        if op == "delete":
            path = self.path(r["path"])
            mode = path.lstat().st_mode
            if stat.S_ISDIR(mode):
                path.rmdir()
            elif stat.S_ISREG(mode):
                path.unlink()
            else:
                raise ValueError("Only regular files and empty directories can be deleted")
            return {}
        key = r.get("transfer")
        if not isinstance(key, str) or not 0 < len(key) <= 128:
            raise ValueError("Invalid transfer identifier")
        if op in ("readOpen", "writeOpen"):
            if key in self.transfers or len(self.transfers) >= 4:
                raise ValueError("Transfer already open or too many transfers")
            path = self.path(r["path"])
            if op == "readOpen":
                if not stat.S_ISREG(path.lstat().st_mode):
                    raise ValueError("Select a regular file")
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_BINARY", 0) |
                             getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
                stream = os.fdopen(fd, "rb")
                info = os.fstat(fd)
                if not stat.S_ISREG(info.st_mode):
                    stream.close()
                    raise ValueError("Select a regular file")
                self.transfers[key] = dict(file=stream, size=info.st_size)
                return dict(size=info.st_size)
            size = integer(r.get("size", 0), 2**63-1)
            if os.path.lexists(path):
                raise FileExistsError("A file with this name already exists")
            while True:
                temp = tempfile.NamedTemporaryFile(mode="wb", suffix=".tmp", dir=path.parent, delete=False)
                staged = Path(temp.name)
                if staged != path:
                    break
                temp.close()
                staged.unlink()
            self.staged.add(staged)
            self.transfers[key] = dict(file=temp, size=size, temp=staged, path=r["path"])
            return {}
        if op == "abort":
            if key in self.transfers:
                self.release(key)
            return {}
        state = self.transfers[key]
        stream = state["file"]
        position = stream.tell()
        if op in ("read", "write") and r.get("offset", 0) != position:
            raise ValueError("Unexpected transfer offset")
        remaining = state["size"] - position
        if op == "read" and "temp" not in state:
            count = integer(r["size"], CHUNK)
            if not count:
                raise ValueError("Invalid download chunk size")
            data = stream.read(min(count, remaining))
            if len(data) < min(count, remaining):
                raise OSError("Source file changed during transfer")
            return dict(body=data, eof=len(data) == remaining)
        if op == "write" and "temp" in state:
            if len(upload) > remaining:
                raise ValueError("Invalid upload chunk size")
            stream.write(upload)
            return {}
        if op == "finish":
            try:
                if position != state["size"]:
                    raise ValueError("Incomplete transfer")
                stream.close()
                if "temp" in state:
                    path = self.path(state["path"])
                    if os.name == "nt":
                        os.rename(state["temp"], path)  # Windows refuses an existing destination.
                    else:
                        os.link(state["temp"], path)    # Publish atomically without replacing a file.
            finally:
                self.release(key)
            return {}
        raise ValueError("Unsupported file operation")


def receive(reader):
    line = reader.readline(FRAME + 1)
    if not line:
        raise EOFError("GuestGate disconnected")
    if len(line) > FRAME or not line.endswith(b"\n"):
        raise ValueError("Invalid frame length")
    value = json.loads(line.decode("utf-8"))
    if not isinstance(value, dict):
        raise ValueError("Expected a JSON object")
    return value


def send(sock, value):
    body = value.pop("body", None)
    if body is not None:
        value.update(encoding="raw", size=len(body))
    frame = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    if len(frame) > FRAME:
        raise ValueError("Reply exceeds frame limit")
    sock.sendall(frame)
    if body:
        sock.sendall(body)


def main():
    parser = argparse.ArgumentParser(description="Share a chosen guest folder with GuestGate until this terminal closes.")
    parser.add_argument("gateway", nargs="?")
    parser.add_argument("port", nargs="?", type=int)
    # Allow the positional spelling without overriding an explicit --folder.
    parser.add_argument("folder", nargs="?", default=argparse.SUPPRESS)
    parser.add_argument("--folder", metavar="PATH", default="C:\\" if os.name == "nt" else "/",
                        help="Directory to share (default: %(default)s)")
    parser.add_argument("--token", default=DEFAULT_TOKEN)
    args = parser.parse_args()
    if not args.token:
        raise ValueError("Get a new client script from the current GuestGate file manager")
    address = str(ipaddress.IPv4Address(args.gateway or DEFAULT_GATEWAY or input("Virtual gateway IPv4: ").strip()))
    port = args.port if args.port is not None else DEFAULT_PORT or int(input("Virtual port: "))
    if not 1 <= port <= 65535:
        raise ValueError("Enter a valid virtual port")
    if not args.folder:
        return
    root = Path(args.folder).expanduser().resolve(strict=True)
    if not root.is_dir():
        raise ValueError("Choose an existing directory")
    print("Sharing for this GuestGate session:", root, flush=True)
    files = Files(root)
    try:
        with socket.create_connection((address, port), timeout=10) as sock, sock.makefile("rb") as reader:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.settimeout(120)
            send(sock, dict(op="hello", token=args.token))
            try:
                ready = receive(reader)
            except EOFError:
                raise ValueError("Session expired or unavailable. Get a new GuestGate client script.") from None
            if ready.get("op") != "ready":
                raise ValueError("Session expired or unavailable. Get a new GuestGate client script.")
            sock.settimeout(None)
            print("Connected. Press Ctrl+C or close the file manager to disconnect.", flush=True)
            while True:
                request = receive(reader)
                request_id = request.get("id")
                if type(request_id) is not int or request_id <= 0:
                    raise ValueError("Invalid request identifier")
                upload = None
                if "data" in request or ("encoding" in request and request.get("op") != "write"):
                    raise ValueError("Unexpected file data in request header")
                if request.get("op") == "write":
                    size = integer(request.get("size"), CHUNK)
                    if request.get("encoding") != "raw" or size == 0:
                        raise ValueError("Invalid binary upload frame")
                    # Use the same buffered reader as the control lines. It
                    # can already contain part of the body or the next header.
                    upload = reader.read(size)
                    if len(upload) != size:
                        raise EOFError("Truncated upload body")
                try:
                    reply = files.request(request, upload)
                except (OSError, KeyError, ValueError, TypeError) as exc:
                    reply = dict(error=str(exc)[:512] or "File operation failed")
                reply["id"] = request_id
                send(sock, reply)
    finally:
        files.close()


if __name__ == "__main__":
    try:
        main()
    except (EOFError, KeyboardInterrupt):
        print("Session closed.")
    except (OSError, ValueError) as exc:
        sys.exit(str(exc))
