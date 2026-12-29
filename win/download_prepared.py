#!/usr/bin/env python3
"""Download a prepared game archive or bare .nsz from a direct https link.

Used by the universal IPA workflow when prepared_build_url is given
instead of a WavyKisuke/Ports release tag. The URL is read from an
environment variable (never argv, so it cannot land in a process list
or a step's command echo) and is never printed: logs name only the
host, the byte count and the detected archive kind. The query string
may carry a download token, so it is masked with ::add-mask:: before
anything else can echo it.

Supported links:
- any direct https URL serving one archive file or bare .nsz package
  (.tar.zst/.tar/.tar.gz/.zip/.7z/.rar/.nsz; kind sniffed from magic
  bytes, so extension-less links work too)
- Google Drive share links (drive.google.com/file/d/<id>/...,
  drive.google.com/open?id=<id>, .../uc?id=<id>): rewritten to the
  usercontent download endpoint, and the large-file virus-scan
  interstitial (an HTML form) is followed once if Drive serves it.
  The file must be shared "anyone with the link"; Drive's per-file
  download quota can still refuse very popular/large files.

Parallel download: file hosts often throttle each connection, so a
19 GiB archive can take most of a short runner session single-stream.
For a non-Drive link this first probes with a 8 KiB Range request
(which also sniffs the archive kind and learns the total size). If
the host answers 206 with a total, the archive is fetched over
several ranged connections: aria2c when installed, otherwise
parallel curl range segments written at their offsets in one file
(no part files, no concat pass, no extra disk). A failed segment
resumes from the bytes it already wrote. Any parallel failure falls
back to the single-stream download below, so range support is an
optimisation, never a requirement. The URL and cookies are handed
to aria2c/curl on stdin (input file / config), never argv, and
their output is redacted before it reaches the log.
Env: PREPARED_PARALLEL_DOWNLOAD=0 disables it,
PREPARED_DOWNLOAD_CONNECTIONS=<n> (default 16, max 32),
PREPARED_DOWNLOAD_TOOL=auto|aria2|curl|single forces a tool.

Writes PREPARED_ARCHIVE (path) and PREPARED_ARCHIVE_KIND
(tar.zst|tar|tar.gz|zip|7z|rar|nsz) to --github-env, or stdout as KEY=VALUE.
Exit 0 on success, 1 on a download/validation error.
"""
import argparse
import http.cookiejar
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from html.parser import HTMLParser
from pathlib import Path

CHUNK = 8 << 20
# Below this a single stream is fine and parallel setup is not worth it.
PARALLEL_MIN_BYTES = 32 << 20
# Some file hosts serve an HTML page (or 503) to non-browser clients
# but the archive to a browser; present as one. The cookie jar below
# is shared across attempts so a cookie set by a first HTML response
# rides on the retry.
BROWSER_HEADERS = {
    "User-Agent": ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
                   "AppleWebKit/537.36 (KHTML, like Gecko) "
                   "Chrome/131.0.0.0 Safari/537.36"),
    "Accept": ("text/html,application/xhtml+xml,application/xml;q=0.9,"
               "application/octet-stream,*/*;q=0.8"),
    "Accept-Language": "en-US,en;q=0.9",
}
DRIVE_HOSTS = {"drive.google.com", "docs.google.com"}


class DownloadError(Exception):
    pass


def validate_url(url):
    """Return the parsed URL, or raise DownloadError. https only, no
    embedded credentials (user:pass@host), no whitespace."""
    if not url or any(c.isspace() for c in url):
        raise DownloadError("prepared_build_url is empty or contains whitespace.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise DownloadError("prepared_build_url must be an https link.")
    if not parsed.hostname:
        raise DownloadError("prepared_build_url has no host.")
    if parsed.username or parsed.password:
        raise DownloadError(
            "prepared_build_url must not embed credentials (user:pass@host); "
            "use a public or token-in-query link instead.")
    return parsed


def drive_file_id(parsed):
    """Google Drive file id from a share link, else None."""
    if parsed.hostname not in DRIVE_HOSTS:
        return None
    m = re.search(r"/file/d/([A-Za-z0-9_-]+)", parsed.path)
    if m:
        return m.group(1)
    ids = urllib.parse.parse_qs(parsed.query).get("id")
    if ids and re.fullmatch(r"[A-Za-z0-9_-]+", ids[0]):
        return ids[0]
    return None


def drive_download_url(file_id):
    return ("https://drive.usercontent.google.com/download?id="
            + urllib.parse.quote(file_id) + "&export=download&confirm=t")


class _FormParser(HTMLParser):
    """First form's action + hidden fields (Drive's confirm page)."""

    def __init__(self):
        super().__init__()
        self.action = None
        self.fields = {}

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form" and self.action is None:
            self.action = a.get("action")
        elif tag == "input" and a.get("name"):
            self.fields[a["name"]] = a.get("value", "")


def interstitial_url(html, base):
    """Follow-up download URL from a Drive virus-scan/confirm page."""
    parser = _FormParser()
    parser.feed(html)
    if parser.action:
        query = urllib.parse.urlencode(parser.fields)
        return urllib.parse.urljoin(base, parser.action) + (
            ("?" + query) if query else "")
    m = re.search(r'href="(/uc\?[^"]*confirm=[^"]*)"', html)
    if m:
        return urllib.parse.urljoin(base, m.group(1).replace("&amp;", "&"))
    return None


def sniff_kind(head):
    """Prepared kind from magic bytes (head = first bytes, up to 8 KiB)."""
    # Bare .nsz: a PFS0 container (like .nsp) whose entries are .ncz.
    # The PFS0 string table sits in the head, so .ncz names sniff it;
    # a plain .nsp (only .nca entries) is not accepted as .nsz.
    if head[:4] == b"PFS0" and b".ncz" in head.lower():
        return "nsz"
    if head[:4] == bytes((0x28, 0xB5, 0x2F, 0xFD)):
        return "tar.zst"
    if head[:6] == bytes((0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C)) or head.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):  # 7z or RAR/RAR5
        return "rar" if head.startswith(b"Rar!") else "7z"
    if head[:4] in (bytes((0x50, 0x4B, 0x03, 0x04)),
                    bytes((0x50, 0x4B, 0x05, 0x06)),
                    bytes((0x50, 0x4B, 0x07, 0x08))):
        return "zip"
    if head[:3] == bytes((0x1F, 0x8B, 0x08)):
        return "tar.gz"
    if len(head) > 262 and head[257:262] == b"ustar":
        return "tar"
    return None


def _open(opener, url, headers=None):
    merged = dict(BROWSER_HEADERS)
    if headers:
        merged.update(headers)
    req = urllib.request.Request(url, headers=merged)
    return opener.open(req, timeout=120)


def _connections():
    try:
        n = int(os.environ.get("PREPARED_DOWNLOAD_CONNECTIONS", "16"))
    except ValueError:
        n = 16
    return max(1, min(32, n))


def _redact(text, secrets):
    for secret in secrets:
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def _secrets(url, cookie_header):
    query = urllib.parse.urlsplit(url).query
    return [url, query, cookie_header]


def _cookie_header(jar, url):
    """Cookie header for url's host from the probe's jar, else ''."""
    host = urllib.parse.urlsplit(url).hostname or ""
    pairs = []
    for cookie in jar:
        domain = (cookie.domain or "").lstrip(".")
        if domain and (host == domain or host.endswith("." + domain)):
            pairs.append(f"{cookie.name}={cookie.value}")
    return "; ".join(pairs)


def _headers(cookie_header):
    headers = dict(BROWSER_HEADERS)
    if cookie_header:
        headers["Cookie"] = cookie_header
    return headers


def _verify_file(dest, total, kind):
    """Size + magic check after a parallel download."""
    try:
        size = dest.stat().st_size
    except OSError:
        return False
    if size != total:
        print(f"[download] parallel result is {size} bytes, "
              f"expected {total}")
        return False
    with open(dest, "rb") as fh:
        if sniff_kind(fh.read(8192)) != kind:
            print("[download] parallel result has wrong magic bytes")
            return False
    return True


def _download_aria2(url, dest, total, kind, cookie_header, connections):
    aria2c = shutil.which("aria2c")
    if not aria2c:
        return False
    # A stale partial without its .aria2 control file cannot be
    # trusted to hold the ranges it claims; start clean.
    for stale in (dest, Path(str(dest) + ".aria2")):
        try:
            stale.unlink()
        except OSError:
            pass
    # URL, headers and output go in the stdin input file, never argv.
    lines = [url]
    for name, value in _headers(cookie_header).items():
        lines.append(f" header={name}: {value}")
    lines.append(f" dir={dest.parent}")
    lines.append(f" out={dest.name}")
    cmd = [aria2c, "--input-file=-",
           f"--max-connection-per-server={connections}",
           f"--split={connections * 8}", "--piece-length=1M",
           "--min-split-size=1M", "--stream-piece-selector=geom",
           "--continue=true",
           "--file-allocation=none",
           "--max-tries=10", "--retry-wait=5",
           "--timeout=60", "--connect-timeout=30",
           "--summary-interval=30", "--show-console-readout=false",
           "--download-result=hide",
           "--auto-file-renaming=false", "--allow-overwrite=true"]
    print(f"[download] aria2c: {connections} connections, "
          f"{total / (1 << 30):.1f} GiB")
    secrets = _secrets(url, cookie_header)
    try:
        proc = subprocess.Popen(
            cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT, text=True, errors="replace")
    except OSError as exc:
        print(f"[download] aria2c did not start ({type(exc).__name__})")
        return False
    try:
        proc.stdin.write("\n".join(lines) + "\n")
        proc.stdin.close()
    except OSError:
        pass
    for line in proc.stdout:
        line = _redact(line.rstrip(), secrets)
        if line.strip():
            print(f"[aria2] {line}")
    proc.wait()
    if proc.returncode != 0:
        print(f"[download] aria2c exited {proc.returncode}")
        return False
    return _verify_file(dest, total, kind)


def _curl_config(url, cookie_header, start, end, header_path):
    def quoted(value):
        return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'
    lines = [f"url = {quoted(url)}",
             "location", "fail", "silent", "show-error",
             "connect-timeout = 20",
             # Abort a stalled connection so the segment can resume
             # on a fresh one instead of hanging the runner session.
             "speed-limit = 1024", "speed-time = 60",
             f"range = {quoted(f'{start}-{end}')}",
             f"dump-header = {quoted(str(header_path))}"]
    for name, value in _headers(cookie_header).items():
        lines.append(f"header = {quoted(name + ': ' + value)}")
    return "\n".join(lines) + "\n"


def _curl_segment(curl, url, dest, total, cookie_header,
                  seg_start, seg_end, progress, lock, errors, index):
    """Fetch one byte range with curl, resuming short reads.

    Writes at the segment's offset in the shared file (own handle per
    thread). Only a 206 whose Content-Range starts exactly where the
    attempt asked counts; anything else restarts the segment, so a
    host ignoring Range cannot silently corrupt the archive.
    """
    seg_len = seg_end - seg_start + 1
    written = 0
    secrets = _secrets(url, cookie_header)
    for attempt in range(1, 6):
        if written >= seg_len:
            return
        start = seg_start + written
        with tempfile.TemporaryDirectory() as tmp:
            header_path = Path(tmp) / "headers.txt"
            config = _curl_config(url, cookie_header, start, seg_end,
                                  header_path)
            try:
                proc = subprocess.Popen(
                    [curl, "--config", "-"], stdin=subprocess.PIPE,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            except OSError as exc:
                errors.append(f"segment {index}: curl did not start "
                              f"({type(exc).__name__})")
                return
            err_chunks = []

            def drain_stderr():
                err_chunks.append(proc.stderr.read())

            drain = threading.Thread(target=drain_stderr, daemon=True)
            drain.start()
            try:
                proc.stdin.write(config.encode())
                proc.stdin.close()
            except OSError:
                pass
            received = 0
            with open(dest, "r+b") as out:
                out.seek(start)
                while True:
                    chunk = proc.stdout.read(1 << 20)
                    if not chunk:
                        break
                    # Cap at the segment end: a 200 full-file body
                    # must not spill into the next segment.
                    room = seg_len - written - received
                    if room <= 0:
                        proc.kill()
                        break
                    if len(chunk) > room:
                        chunk = chunk[:room]
                    out.write(chunk)
                    received += len(chunk)
                    with lock:
                        progress[0] += len(chunk)
            proc.wait()
            drain.join(timeout=5)
            status = None
            range_start = None
            range_total = None
            try:
                blocks = header_path.read_text(
                    errors="replace").strip().split("\r\n\r\n")
                last = blocks[-1] if blocks else ""
                m = re.search(r"HTTP/[\d.]+ (\d+)", last)
                status = int(m.group(1)) if m else None
                m = re.search(r"(?im)^content-range:\s*bytes "
                              r"(\d+)-(\d+)/(\d+)", last)
                if m:
                    range_start = int(m.group(1))
                    range_total = int(m.group(3))
            except OSError:
                pass
            if (status == 206 and range_start == start
                    and range_total == total):
                written += received
                if written >= seg_len:
                    return
                # Short read: resume from where it stopped.
            else:
                # Wrong range/body: bytes just written are not the
                # segment's; restart it and un-count progress.
                with lock:
                    progress[0] -= written + received
                written = 0
                err = _redact(
                    b"".join(err_chunks).decode("utf-8", "replace"),
                    secrets).strip()
                print(f"[download] segment {index} attempt {attempt}: "
                      f"HTTP {status}, curl exit {proc.returncode}"
                      + (f", {err[:200]}" if err else ""))
            if attempt < 5:
                time.sleep(min(2 ** attempt, 10))
    errors.append(f"segment {index}: incomplete after retries "
                  f"({written}/{seg_len} bytes)")


def _download_curl(url, dest, total, kind, cookie_header, connections):
    curl = shutil.which("curl")
    if not curl:
        return False
    # Pre-size (sparse where the filesystem allows) so segments can
    # write at their offsets; no part files, no concat, no 2x disk.
    with open(dest, "wb") as out:
        out.truncate(total)
    seg_len = -(-total // connections)
    progress = [0]
    lock = threading.Lock()
    errors = []
    threads = []
    print(f"[download] curl: {connections} ranged segments, "
          f"{total / (1 << 30):.1f} GiB")
    started = time.monotonic()
    for index in range(connections):
        seg_start = index * seg_len
        if seg_start >= total:
            break
        seg_end = min(total, seg_start + seg_len) - 1
        thread = threading.Thread(
            target=_curl_segment,
            args=(curl, url, dest, total, cookie_header,
                  seg_start, seg_end, progress, lock, errors, index))
        thread.start()
        threads.append(thread)
    next_mark = 512 << 20
    while any(t.is_alive() for t in threads):
        for t in threads:
            t.join(timeout=5)
        with lock:
            done = progress[0]
        if done >= next_mark:
            elapsed = max(time.monotonic() - started, 0.1)
            print(f"[download] {done / (1 << 30):.1f} / "
                  f"{total / (1 << 30):.1f} GiB "
                  f"({done / elapsed / (1 << 20):.1f} MiB/s) ...")
            next_mark += 512 << 20
    if errors:
        for error in errors:
            print(f"[download] {error}")
        return False
    return _verify_file(dest, total, kind)


def _probe_parallel(opener, target, jar):
    """8 KiB Range probe. Returns (final_url, total, kind,
    cookie_header) when parallel ranged download looks usable,
    else None (caller falls back to single-stream, which reports
    any real error). Never raises for a host problem."""
    if os.environ.get("PREPARED_PARALLEL_DOWNLOAD", "1") == "0":
        return None
    tool = os.environ.get("PREPARED_DOWNLOAD_TOOL", "auto").lower()
    if tool == "single":
        return None
    if tool in ("auto", "aria2") and shutil.which("aria2c"):
        pass
    elif tool in ("auto", "curl") and shutil.which("curl"):
        pass
    else:
        print("[download] no aria2c/curl for parallel download; "
              "single-stream")
        return None
    url = target
    for attempt in (1, 2, 3):
        try:
            resp = _open(opener, url, {"Range": "bytes=0-8191"})
        except Exception as exc:
            code = getattr(exc, "code", None)
            print("[download] range probe failed"
                  + (f" (HTTP {code})" if code
                     else f" ({type(exc).__name__})")
                  + "; single-stream")
            return None
        with resp:
            status = getattr(resp, "status", None) or resp.getcode()
            ctype = (resp.headers.get("Content-Type") or "").lower()
            head = resp.read(8192)
            kind = sniff_kind(head)
            if kind is None and ("text/html" in ctype
                                 or head.lstrip()[:1] == b"<"):
                html = head.decode("utf-8", "replace") + resp.read(
                    1 << 20).decode("utf-8", "replace")
                follow = interstitial_url(html, resp.geturl())
                if follow and attempt < 3:
                    url = follow
                    continue
                if attempt < 3:
                    # Cookie/browser-header check; retry the probe
                    # with whatever the jar now holds.
                    continue
                return None
            if kind is None:
                return None
            if status != 206:
                print(f"[download] host ignored Range (HTTP {status}); "
                      "single-stream")
                return None
            m = re.fullmatch(
                r"bytes 0-(\d+)/(\d+)",
                (resp.headers.get("Content-Range") or "").strip())
            if not m:
                print("[download] no usable Content-Range; "
                      "single-stream")
                return None
            total = int(m.group(2))
            if total < PARALLEL_MIN_BYTES:
                return None
            final_url = resp.geturl()
            print(f"[download] range probe ok: {total} bytes, "
                  f"kind={kind}, cookies={len(jar)}")
            return final_url, total, kind, _cookie_header(jar, final_url)
    return None


def _download_parallel(opener, target, dest, jar):
    """Parallel ranged download, or None to fall back single-stream."""
    probe = _probe_parallel(opener, target, jar)
    if probe is None:
        return None
    final_url, total, kind, cookie_header = probe
    tool = os.environ.get("PREPARED_DOWNLOAD_TOOL", "auto").lower()
    connections = _connections()
    attempts = []
    if tool in ("auto", "aria2"):
        attempts.append(("aria2c", _download_aria2))
    if tool in ("auto", "curl"):
        attempts.append(("curl", _download_curl))
    for name, fetch in attempts:
        try:
            if fetch(final_url, dest, total, kind,
                     cookie_header, connections):
                return total, kind
        except Exception as exc:  # never let the optimisation kill it
            print(f"[download] {name} parallel failed "
                  f"({type(exc).__name__})")
        print(f"[download] {name} parallel did not complete; "
              "falling back")
    return None


def _download_single(opener, target, dest, jar):
    """Stream target to dest; return (bytes, kind). Follows one Drive
    interstitial. Raises DownloadError with a token-free message."""
    host = urllib.parse.urlsplit(target).hostname
    for attempt in (1, 2, 3):
        try:
            resp = _open(opener, target)
        except Exception as exc:  # HTTPError/URLError: message may hold the URL
            code = getattr(exc, "code", None)
            raise DownloadError(
                f"download from {host} failed"
                + (f" (HTTP {code})" if code else f" ({type(exc).__name__})")
                + "; check the link is public and not expired.")
        with resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            status = getattr(resp, "status", None) or resp.getcode()
            print(f"[download] attempt {attempt}: {host} HTTP {status}, "
                  f"content-type={ctype or 'none'}, "
                  f"cookies={len(jar)}")
            head = resp.read(8192)
            kind = sniff_kind(head)
            if kind is None and ("text/html" in ctype
                                 or head.lstrip()[:1] == b"<"):
                html = head.decode("utf-8", "replace") + resp.read(
                    1 << 20).decode("utf-8", "replace")
                follow = interstitial_url(html, resp.geturl())
                if follow and attempt < 3:
                    print(f"[download] {host} served a confirm page "
                          f"(content-type={ctype or 'none'}); following it")
                    target = follow
                    host = urllib.parse.urlsplit(target).hostname
                    continue
                if attempt < 3:
                    # Host may set a cookie / check the browser headers
                    # on the first hit and serve the file on retry.
                    print(f"[download] {host} served HTML "
                          f"(content-type={ctype or 'none'}, "
                          f"cookies={len(jar)}); retrying with cookies")
                    continue
                raise DownloadError(
                    f"{host} served a web page, not an archive "
                    f"(content-type={ctype or 'none'}). For Google "
                    "Drive the file must be shared 'anyone with the link'; "
                    "for other hosts use the direct file link, not a "
                    "landing page.")
            if kind is None:
                raise DownloadError(
                    f"download from {host} is not a .tar.zst/.tar/.tar.gz/"
                    f".zip/.7z/.rar archive or bare .nsz (unrecognised magic, "
                    f"content-type={ctype or 'none'}). Split "
                    ".part-* archives are not supported over a link; "
                    "upload one archive or .nsz file.")
            total = len(head)
            next_mark = 512 << 20
            with open(dest, "wb") as out:
                out.write(head)
                while True:
                    chunk = resp.read(CHUNK)
                    if not chunk:
                        break
                    out.write(chunk)
                    total += len(chunk)
                    if total >= next_mark:
                        print(f"[download] {total / (1 << 30):.1f} GiB ...")
                        next_mark += 512 << 20
            return total, kind
    raise DownloadError(f"download from {host} did not produce an archive.")


def download(url, dest):
    """Download url to dest; return (bytes, kind).

    Parallel ranged download first for direct links (see module
    docstring); Drive links and any parallel failure use the
    single-stream path, which raises DownloadError token-free.
    """
    parsed = validate_url(url)
    file_id = drive_file_id(parsed)
    target = drive_download_url(file_id) if file_id else url
    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(jar))
    if not file_id:
        result = _download_parallel(opener, target, dest, jar)
        if result is not None:
            return result
    return _download_single(opener, target, dest, jar)


def mask_url(url):
    """Register the URL (and its query) as masked in Actions logs."""
    if os.environ.get("GITHUB_ACTIONS") == "true":
        print(f"::add-mask::{url}")
        query = urllib.parse.urlsplit(url).query
        if query:
            print(f"::add-mask::{query}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--url-env", default="PREPARED_URL",
                    help="environment variable holding the link")
    ap.add_argument("--out", required=True, help="prepared file to write")
    ap.add_argument("--github-env", default="",
                    help="file to append PREPARED_ARCHIVE[_KIND] to")
    args = ap.parse_args(argv)

    url = os.environ.get(args.url_env, "").strip()
    mask_url(url)
    try:
        dest = Path(args.out)
        dest.parent.mkdir(parents=True, exist_ok=True)
        total, kind = download(url, dest)
    except DownloadError as exc:
        print(f"::error::{exc}")
        return 1
    print(f"[download] {total} bytes, kind={kind}, saved as {dest.name}")
    lines = f"PREPARED_ARCHIVE={dest}\nPREPARED_ARCHIVE_KIND={kind}\n"
    if args.github_env:
        with open(args.github_env, "a", encoding="utf-8") as fh:
            fh.write(lines)
    else:
        sys.stdout.write(lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
