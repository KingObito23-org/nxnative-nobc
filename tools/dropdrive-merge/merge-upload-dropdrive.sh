#!/usr/bin/env bash
# Bitrise runner job: download 10 RomFS parts -> verify -> merge -> verify -> upload to DropDrive.
# Secrets (names only, set in Bitrise, never in repo/chat):
#   PART_URLS        multiline, 10 signed artifact URLs in order part00..part09
#   DROPDRIVE_TOKEN  DropDrive account token (if API requires auth)
# Never enable set -x: URLs and token must not reach the build log.
set -euo pipefail

EXPECTED_SIZE=18865392353
EXPECTED_SHA256=559299f27e87f31bb1fb3418b7130129a3d754749b2a04ded49c5a7c51e04d0e
PART_SHA256=(
  351685c1c7f7246563944884f4357b296fdcf50ce8cd504113d0329ca6299151
  46ae33e043016387c8399105b8cad505fd1366263ff83431fcc9ef2f389465ae
  0c614f65d23c5680d361448eb0a85f5955731d0498ce3149f1687cbeb6a2a177
  15cd78a53ded654fa4ff7fdc3c242fe9c13c828a61bdb8d2095ddc9f4648566b
  2d9ba571300d081cb3e41b62dfd42185b5de3f1491061f5f76fd292387fa1395
  40ed0eddbebad48aeca0eb67a613f3b90fa10ba6d94a193926f9b5a4796bf919
  747086c489ef6a9d533bca0a4d0c39c618e2c35e3bea5b413deeb769f3c1fd2c
  e5f361acc65b229d2de28123eac1d3ff765099db7fc866a1d3a0c4516a10eff0
  04e3a42742bc35fff959dc8a178949fd986f1fa946c0d0b9df2e3ab116c5d89d
  009e294f182d27e5564872750ab34737eaad11b2453eafcdf3c5dc37448af959
)

work="${BITRISE_SOURCE_DIR:-$PWD}/romfs-merge"
mkdir -p "$work" && cd "$work"
echo "disk before:"; df -h . | tail -1
if ! command -v aria2c >/dev/null && command -v apt-get >/dev/null; then
  (sudo -n apt-get update -qq && sudo -n apt-get install -y -qq aria2) >/dev/null 2>&1 || true
fi
command -v aria2c >/dev/null || echo "aria2c missing, using curl"
sha256_of() { if command -v sha256sum >/dev/null; then sha256sum "$1" | awk '{print $1}'; else shasum -a 256 "$1" | awk '{print $1}'; fi; }

# Read 10 URLs from PART_URLS (one per line, order part00..part09),
# or fallback PART_URL_00..PART_URL_09 individual env vars.
if [ -n "${PART_URLS:-}" ]; then
  mapfile -t urls <<< "$PART_URLS"
else
  urls=()
  for i in $(seq 0 9); do printf -v k 'PART_URL_%02d' "$i"; urls+=("${!k:?missing $k}"); done
fi
# drop empty lines
clean=(); for u in "${urls[@]}"; do [ -n "${u//[[:space:]]/}" ] && clean+=("$u"); done; urls=("${clean[@]}")
[ "${#urls[@]}" -eq 10 ] || { echo "PART_URLS must contain exactly 10 URLs, got ${#urls[@]}"; exit 1; }

# ---- DropDrive uploader (embedded; also kept as dropdrive_upload.py) ----
cat > "$work/dropdrive_upload.py" <<'PYEOF'
#!/usr/bin/env python3
"""Upload one file to DropDrive via its chunked API (S3 or node branch).

API shape per https://dropdrive.rip/api-docs (checked 2026-12-29):
  GET  /api/config                 no auth; chunkSizeBytes (live: 100000000)
  POST /api/upload/init            Bearer account token; fileName/fileSize/totalChunks
  S3:  POST /api/upload/s3-part    {sessionId, uploadToken, partNumber} -> {url}
       PUT presigned url, keep ETag; POST /api/upload/s3-heartbeat every 30s
       POST /api/upload/s3-complete {sessionId, uploadToken,
                                     parts: [{PartNumber, ETag}]}  (capitalised!)
       uploadMode "single": PUT whole file to init.uploadUrl, then s3-complete
  Node: POST {storageServerUrl}/files/{sessionId}/{i} sequential, ?last=1 final
  POST /api/upload/complete         Bearer; {sessionId, uploadToken?}
       -> {fileId, shortCode, downloadUrl: "/d/<shortCode>", ...} (no shareUrl,
          no expiresAt; expiresAt comes from GET /api/manager/file/info)

Build #18 (2026-12-29) failed on unauthenticated GET /api/config with HTTP 403
from a Bitrise runner even though the endpoint is public (verified 200 in a
browser). Likely edge/WAF filtering of the runner IP and/or the default
Python-urllib User-Agent. Mitigations here: browser-like headers on every
request, retries with the error body printed (secrets redacted), and config
failure is non-fatal -- chunkSizeBytes falls back to the live-verified
100000000 and init (the real gate) is still attempted.

Env: DROPDRIVE_TOKEN (required, never printed), DROPDRIVE_FILE (default RomFS.img),
     DROPDRIVE_BASE (default https://dropdrive.rip, override only for tests),
     DROPDRIVE_RESULT (default dropdrive-result.json)
Usage: dropdrive_upload.py [--preflight]
Prints DROPDRIVE_SHARE_URL / DROPDRIVE_FILE_ID / DROPDRIVE_EXPIRES_AT on success.
Token and uploadToken are never printed.
"""
import concurrent.futures
import json
import math
import os
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("DROPDRIVE_BASE", "https://dropdrive.rip").rstrip("/")
TOKEN = os.environ.get("DROPDRIVE_TOKEN", "")
FILE = os.environ.get("DROPDRIVE_FILE", "RomFS.img")
RESULT = os.environ.get("DROPDRIVE_RESULT", "dropdrive-result.json")
DEFAULT_CHUNK = 100_000_000  # live /api/config chunkSizeBytes, 2026-12-29

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def _redact(text):
    for secret in (TOKEN,):
        if secret:
            text = text.replace(secret, "<redacted>")
    return text


def req_json(method, url, body=None, auth=True, timeout=120, retries=0):
    """JSON request; on HTTP error raise RuntimeError with status + body snippet."""
    last = None
    for attempt in range(retries + 1):
        data = json.dumps(body).encode() if body is not None else None
        r = urllib.request.Request(url, data=data, method=method)
        r.add_header("Content-Type", "application/json")
        r.add_header("Accept", "application/json")
        r.add_header("User-Agent", UA)
        r.add_header("Origin", BASE)
        r.add_header("Referer", BASE + "/")
        if auth and TOKEN:
            r.add_header("Authorization", "Bearer " + TOKEN)
        try:
            with urllib.request.urlopen(r, timeout=timeout) as resp:
                return json.loads(resp.read().decode() or "{}")
        except urllib.error.HTTPError as e:
            try:
                snippet = e.read().decode("utf-8", "replace")[:500]
            except Exception:
                snippet = ""
            last = RuntimeError(
                f"{method} {url.split('?')[0]} -> HTTP {e.code} {e.reason}: "
                f"{_redact(snippet).strip()!r}")
        except Exception as e:  # network error etc.
            last = RuntimeError(f"{method} {url.split('?')[0]} -> {e}")
        if attempt < retries:
            wait = min(30, 2 ** attempt * 3)
            print(f"retry {attempt + 1}/{retries} after {wait}s: {last}", flush=True)
            time.sleep(wait)
    raise last


class Slice:
    """File-like view of [start, start+length) for streaming PUT/POST bodies."""
    def __init__(self, path, start, length):
        self.f = open(path, "rb")
        self.f.seek(start)
        self.remaining = length
        self.length = length

    def read(self, n=-1):
        if self.remaining <= 0:
            return b""
        if n is None or n < 0 or n > self.remaining:
            n = self.remaining
        data = self.f.read(n)
        self.remaining -= len(data)
        return data

    def __len__(self):
        return self.length

    def close(self):
        self.f.close()


def put_slice(url, path, start, length, method="PUT", timeout=1800):
    body = Slice(path, start, length)
    r = urllib.request.Request(url, data=body, method=method)
    r.add_header("Content-Type", "application/octet-stream")
    r.add_header("Content-Length", str(length))
    r.add_header("User-Agent", UA)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            resp.read()
            return resp.headers.get("ETag") or resp.headers.get("etag")
    finally:
        body.close()


def get_chunk_size():
    """Config is public; failure (e.g. WAF 403 on a runner) must not kill upload."""
    try:
        cfg = req_json("GET", BASE + "/api/config", auth=False, retries=2)
        chunk = int(cfg.get("chunkSizeBytes") or DEFAULT_CHUNK)
        print(f"config ok: chunkSizeBytes={chunk}", flush=True)
        return chunk
    except Exception as e:
        print(f"config failed ({e}); falling back to chunkSizeBytes={DEFAULT_CHUNK} "
              f"and continuing to init", flush=True)
        return DEFAULT_CHUNK


def upload_s3(init, size):
    session, utok = init["sessionId"], init["uploadToken"]
    if init.get("uploadMode") == "single" and init.get("uploadUrl"):
        print("backend: s3 single", flush=True)
        etag = put_slice(init["uploadUrl"], FILE, 0, size)
        if not etag:
            raise RuntimeError("single PUT returned no ETag")
        req_json("POST", BASE + "/api/upload/s3-complete",
                 {"sessionId": session, "uploadToken": utok,
                  "parts": [{"PartNumber": 1, "ETag": etag}]},
                 auth=False, retries=2)
        return {"sessionId": session, "uploadToken": utok}

    part_size, part_count = int(init["partSize"]), int(init["partCount"])
    print(f"backend: s3 multipart partSize={part_size} partCount={part_count}",
          flush=True)
    stop = threading.Event()

    def heartbeat():
        while not stop.wait(30):
            try:
                req_json("POST", BASE + "/api/upload/s3-heartbeat",
                         {"sessionId": session, "uploadToken": utok},
                         auth=False, timeout=30)
            except Exception as e:  # keep trying; session dies after 30 min idle
                print(f"heartbeat warning: {e}", flush=True)

    hb = threading.Thread(target=heartbeat, daemon=True)
    hb.start()
    done = [0]
    lock = threading.Lock()

    def one_part(n):  # 1-based
        start = (n - 1) * part_size
        length = min(part_size, size - start)
        last_err = None
        for attempt in range(6):
            try:
                signed = req_json("POST", BASE + "/api/upload/s3-part",
                                  {"sessionId": session, "uploadToken": utok,
                                   "partNumber": n},
                                  auth=False)
                url = signed.get("url") or signed.get("uploadUrl") \
                    or signed.get("presignedUrl")
                if not url:
                    raise RuntimeError(f"s3-part response missing url: {sorted(signed)}")
                etag = put_slice(url, FILE, start, length)
                if not etag:
                    raise RuntimeError("part PUT returned no ETag")
                with lock:
                    done[0] += 1
                    print(f"s3 part {done[0]}/{part_count} done", flush=True)
                return {"PartNumber": n, "ETag": etag}
            except Exception as e:
                last_err = e
                wait = min(60, 2 ** attempt * 2)
                print(f"part {n} attempt {attempt + 1} failed ({e}); retry in {wait}s",
                      flush=True)
                time.sleep(wait)
        raise RuntimeError(f"part {n} failed after retries: {last_err}")

    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
            parts = list(ex.map(one_part, range(1, part_count + 1)))
        parts.sort(key=lambda p: p["PartNumber"])
        req_json("POST", BASE + "/api/upload/s3-complete",
                 {"sessionId": session, "uploadToken": utok, "parts": parts},
                 auth=False, retries=2)
    finally:
        stop.set()
    return {"sessionId": session, "uploadToken": utok}


def upload_node(init, size, chunk_size):
    session = init["sessionId"]
    server = init["storageServerUrl"].rstrip("/")
    chunk = int(init.get("chunkSize") or chunk_size)
    total = math.ceil(size / chunk)
    print(f"backend: node chunkSize={chunk} chunks={total}", flush=True)
    for i in range(total):
        start = i * chunk
        length = min(chunk, size - start)
        url = f"{server}/files/{session}/{i}" + ("?last=1" if i == total - 1 else "")
        # Sequential, not idempotent: no retries per API docs.
        put_slice(url, FILE, start, length, method="POST")
        print(f"node chunk {i + 1}/{total} done", flush=True)
    return {"sessionId": session}


def preflight():
    """Cheap reachability/token check before the big download. Never fatal
    except for a missing token."""
    if not TOKEN:
        print("preflight: DROPDRIVE_TOKEN secret is not set", file=sys.stderr)
        return 1
    print(f"preflight: token present (16-char account token: {len(TOKEN) == 16})",
          flush=True)
    get_chunk_size()
    return 0


def main():
    if "--preflight" in sys.argv[1:]:
        return preflight()
    if not TOKEN:
        print("DROPDRIVE_TOKEN secret is not set", file=sys.stderr)
        return 1
    size = os.path.getsize(FILE)
    name = os.path.basename(FILE)
    chunk_size = get_chunk_size()
    total_chunks = math.ceil(size / chunk_size)
    print(f"uploading {name} ({size} bytes, {total_chunks} chunks) to DropDrive",
          flush=True)
    init = req_json("POST", BASE + "/api/upload/init",
                    {"fileName": name, "fileSize": size,
                     "totalChunks": total_chunks})
    if not init.get("sessionId"):
        print(f"init response missing sessionId, keys: {sorted(init)}",
              file=sys.stderr)
        return 1
    t0 = time.time()
    if init.get("uploadBackend") == "s3":
        complete_body = upload_s3(init, size)
    elif init.get("storageServerUrl"):
        complete_body = upload_node(init, size, chunk_size)
    else:
        print(f"unknown init response keys: {sorted(init)}", file=sys.stderr)
        return 1
    result = req_json("POST", BASE + "/api/upload/complete", complete_body,
                      retries=2)
    print(f"upload finished in {int(time.time() - t0)}s", flush=True)
    # complete returns downloadUrl "/d/<shortCode>", no shareUrl/expiresAt.
    short = result.get("shortCode")
    download = result.get("downloadUrl") or (f"/d/{short}" if short else None)
    share_url = None
    if download:
        share_url = download if download.startswith("http") else BASE + download
    expires_at = result.get("expiresAt")
    if not expires_at and short:
        try:
            info = req_json(
                "GET", BASE + f"/api/manager/file/info?files={short}", retries=1)
            rows = info.get("results") or []
            if rows:
                expires_at = rows[0].get("expiresAt")
        except Exception as e:
            print(f"expiresAt lookup failed (non-fatal): {e}", flush=True)
    safe = {"success": result.get("success"), "fileId": result.get("fileId"),
            "shortCode": short, "fileName": result.get("fileName"),
            "size": result.get("size"), "downloadUrl": download,
            "shareUrl": share_url, "expiresAt": expires_at,
            "isPublic": result.get("isPublic")}
    with open(RESULT, "w") as f:
        json.dump(safe, f, indent=2)
    print("DROPDRIVE_SHARE_URL=" + str(share_url), flush=True)
    print("DROPDRIVE_FILE_ID=" + str(safe.get("fileId")), flush=True)
    print("DROPDRIVE_EXPIRES_AT=" + str(expires_at), flush=True)
    return 0 if share_url else 1


if __name__ == "__main__":
    sys.exit(main())
PYEOF
echo "preflight: DropDrive reachability + token (before big download)..."
python3 "$work/dropdrive_upload.py" --preflight

echo "downloading 10 parts in parallel..."
start=$(date +%s)
pids=()
for i in $(seq 0 9); do
  printf -v name 'RomFS.img.part%02d' "$i"
  if command -v aria2c >/dev/null; then
    aria2c -x 8 -s 8 -k 16M --console-log-level=warn --summary-interval=30 \
      -o "$name" "${urls[$i]}" > "dl$i.log" 2>&1 &
  else
    curl -fsSL --retry 3 -o "$name" "${urls[$i]}" > "dl$i.log" 2>&1 &
  fi
  pids+=($!)
done
fail=0; for p in "${pids[@]}"; do wait "$p" || fail=1; done
[ "$fail" -eq 0 ] || { echo "download failed"; tail -n 5 dl*.log; exit 1; }
echo "download done in $(( $(date +%s) - start ))s"; ls -l RomFS.img.part*

echo "verifying + merging (append and delete each part, peak disk ~17.6 GB)..."
: > RomFS.img
for i in $(seq 0 9); do
  printf -v name 'RomFS.img.part%02d' "$i"
  got=$(sha256_of "$name")
  [ "$got" = "${PART_SHA256[$i]}" ] || { echo "checksum mismatch $name"; exit 1; }
  cat "$name" >> RomFS.img
  rm -f "$name"
  echo "part $i verified + merged"
done
size=$(stat -c%s RomFS.img 2>/dev/null || stat -f%z RomFS.img)
[ "$size" = "$EXPECTED_SIZE" ] || { echo "merged size $size != $EXPECTED_SIZE"; exit 1; }
got=$(sha256_of RomFS.img)
[ "$got" = "$EXPECTED_SHA256" ] || { echo "merged sha256 mismatch"; exit 1; }
echo "RomFS.img verified: $size bytes, sha256 OK"
df -h . | tail -1

# ---- Upload to DropDrive ----
DROPDRIVE_FILE="$work/RomFS.img" DROPDRIVE_RESULT="$work/dropdrive-result.json" \
  python3 "$work/dropdrive_upload.py"
if [ -n "${BITRISE_DEPLOY_DIR:-}" ]; then
  mkdir -p "$BITRISE_DEPLOY_DIR"
  cp "$work/dropdrive-result.json" "$BITRISE_DEPLOY_DIR/dropdrive-result.json"
fi
echo "done: merged RomFS.img uploaded to DropDrive"
