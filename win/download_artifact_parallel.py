#!/usr/bin/env python3
import argparse, concurrent.futures, json, os, sys, urllib.request, zipfile
from pathlib import Path

def req(url, token, headers=None):
    h={"Authorization":f"Bearer {token}","Accept":"application/vnd.github+json","User-Agent":"parallel-artifact"}
    if headers: h.update(headers)
    return urllib.request.Request(url,headers=h)

def main():
    ap=argparse.ArgumentParser(); ap.add_argument("--repo",required=True); ap.add_argument("--run-id",required=True)
    ap.add_argument("--name",required=True); ap.add_argument("--out",required=True); a=ap.parse_args()
    token=os.environ["GH_TOKEN"]; out=Path(a.out); out.mkdir(parents=True,exist_ok=True)
    api=f"https://api.github.com/repos/{a.repo}/actions/runs/{a.run_id}/artifacts?per_page=100"
    data=json.load(urllib.request.urlopen(req(api,token)))
    arts=[x for x in data["artifacts"] if x["name"].startswith(a.name)]
    if not arts: raise SystemExit(f"no artifact {a.name}")
    for art in arts:
        print(f"artifact {art['name']} {art['size_in_bytes']} bytes",flush=True)
        # get redirect without following
        class NoRedir(urllib.request.HTTPRedirectHandler):
            def redirect_request(self,*args,**kw): return None
        opener=urllib.request.build_opener(NoRedir)
        try:
            opener.open(req(art["archive_download_url"],token))
            raise SystemExit("no redirect")
        except urllib.error.HTTPError as e:
            url=e.headers["Location"]
        # probe size
        r=urllib.request.Request(url,headers={"Range":"bytes=0-0","User-Agent":"parallel-artifact"})
        with urllib.request.urlopen(r) as resp:
            cr=resp.headers.get("Content-Range",""); total=int(cr.rsplit("/",1)[1])
        zip_path=out/(art["name"]+".zip")
        segs=16; chunk=(total+segs-1)//segs
        with open(zip_path,"wb") as f: f.truncate(total)
        def dl(i):
            start=i*chunk; end=min(total-1,start+chunk-1)
            if start>end: return
            r=urllib.request.Request(url,headers={"Range":f"bytes={start}-{end}","User-Agent":"parallel-artifact"})
            with urllib.request.urlopen(r) as resp, open(zip_path,"r+b") as f:
                f.seek(start)
                while True:
                    b=resp.read(1024*1024)
                    if not b: break
                    f.write(b)
            print(f"segment {i} done",flush=True)
        with concurrent.futures.ThreadPoolExecutor(max_workers=segs) as ex:
            list(ex.map(dl,range(segs)))
        dest=out/art["name"] if len(arts)>1 else out
        dest.mkdir(parents=True,exist_ok=True)
        with zipfile.ZipFile(zip_path) as z: z.extractall(dest)
        zip_path.unlink()
        print(f"extracted {art['name']} -> {dest}",flush=True)
if __name__=="__main__": main()
