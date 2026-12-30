"""Fetch only the approved public runtime as inert bytes. Never import or execute the game."""
import argparse, concurrent.futures, importlib.util, json, os, re, subprocess, time, urllib.request, zipfile
from pathlib import Path
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
HERE = Path(__file__).resolve().parent
REVIEW = HERE.parent / "reviewed"
REPO = "https://github.com/ilya1690/tow-and-throw-play.git"
LIVE = "https://ilya1690.github.io/tow-and-throw-play/"
import sys
sys.dont_write_bytecode=True
spec=importlib.util.spec_from_file_location("prepare",HERE/"prepare-cloud-update.py")
m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)

class FixedOrigin(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*unused): raise ValueError("unexpected redirect")

def get(path, limit):
    req=urllib.request.Request(LIVE+path+"?check="+str(time.time_ns()),headers={"Cache-Control":"no-cache"})
    with urllib.request.build_opener(FixedOrigin()).open(req,timeout=45) as r:
        m.need(r.status==200,"public response not 200")
        data=r.read(limit+1);m.need(len(data)<=limit,"public response too large")
        return data

def git(*args):
    return subprocess.check_output(["git","-c","core.hooksPath=/dev/null",*map(str,args)],timeout=240)

def settings():
    mode=os.environ["REQUEST_MODE"]
    m.need(mode in ("rehearsal","gate-check","rehearsal-new","production"),"bad mode")
    mutable=mode in ("production","rehearsal-new")
    reviewdir=Path(os.environ["RUNNER_TEMP"])/"tow-reviewed"
    reviewdir.mkdir(exist_ok=True,mode=0o700)
    if mutable:
        # GitHub dispatch data is JSON, never shell code, paths, URLs or templates.
        raw=os.environ.get("RELEASE_DATA","")
        m.need(0<len(raw.encode("utf8"))<=48000,"release data must be 1..48000 UTF-8 bytes")
        d=json.loads(raw,object_pairs_hook=m.distinct)
        m.need(type(d) is dict and set(d)=={"manifest","notes","previous_version","previous_zip_sha256"},"unknown release input fields")
        manifest=(json.dumps(d["manifest"],indent=2,sort_keys=True,ensure_ascii=False)+"\n").encode()
        notes=(json.dumps(d["notes"],ensure_ascii=False)+"\n").encode()
        c={"public_commit":os.environ["PUBLIC_COMMIT"],"manifest_sha256":os.environ["EXPECTED_SHA256"],
           "previous_version":d["previous_version"],"previous_zip_sha256":d["previous_zip_sha256"],"candidate_enabled":True}
    else:
        m.need(not os.environ.get("RELEASE_DATA"),"fixture modes forbid additional input")
        c=json.loads((REVIEW/"release.json").read_bytes(),object_pairs_hook=m.distinct)
        manifest=(REVIEW/"manifest.json").read_bytes();notes=(REVIEW/"notes.json").read_bytes()
    (reviewdir/"manifest.json").write_bytes(manifest);(reviewdir/"notes.json").write_bytes(notes)
    m.native_index(b"<body></body>",reviewdir/"notes.json")  # validates plain text, field set, lengths
    m.need(set(c)=={"public_commit","manifest_sha256","previous_version","previous_zip_sha256","candidate_enabled"} and type(c["candidate_enabled"]) is bool,"bad reviewed settings")
    m.need(re.fullmatch(r"[a-f0-9]{40}",c["public_commit"]) and m.HEX.fullmatch(c["manifest_sha256"]) and m.HEX.fullmatch(c["previous_zip_sha256"]) and re.fullmatch(r"[1-9][0-9]{12}",c["previous_version"]),"bad reviewed values")
    m.need(os.environ.get("EXPECTED_SHA256")==c["manifest_sha256"] and os.environ.get("PUBLIC_COMMIT")==c["public_commit"],"dispatch differs from reviewed release")
    m.need(len(manifest)<1024*1024 and m.sha(manifest)==c["manifest_sha256"],"wrong manifest")
    names=json.loads(manifest,object_pairs_hook=m.distinct)
    m.need(type(names) is dict and 2<=len(names)<=m.MAX_FILES and "index.html" in names and len(set(k.casefold() for k in names))==len(names),"bad file inventory")
    m.need(all(m.safe_name(k) and isinstance(v,str) and m.HEX.fullmatch(v) for k,v in names.items()),"bad path or digest")
    key=serialization.load_pem_public_key((REVIEW/"updater-public.pem").read_bytes())
    m.need(isinstance(key,rsa.RSAPublicKey) and m.sha(key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))==m.PRODUCTION_SPKI_SHA256,"incorrect updater public key")
    return c,names,key

def snapshot(c,names,key):
    head=git("ls-remote","--exit-code",REPO,"refs/heads/main").decode().split()
    m.need(head==[c["public_commit"],"refs/heads/main"],"public main changed")
    m.need(m.sha(get("play/index.html",256*1024))==names["index.html"],"live browser entry changed")
    feed=get("updates/latest.txt",2048)
    m.need(m.check_pointer(feed,key)==(c["previous_version"],c["previous_zip_sha256"]),"live predecessor differs")
    return feed

def prepare(root,c,names,key):
    root.mkdir(); gitroot=root/"source.git"
    first=snapshot(c,names,key)
    git("clone","--bare","--depth=1","--single-branch","--branch","main",REPO,gitroot)
    commit=c["public_commit"]
    m.need(git("--git-dir",gitroot,"rev-parse","HEAD").decode().strip()==commit,"remote moved while fetching")
    def blob(path,limit):
        incoming=commit+":"+path
        info=git("--git-dir",gitroot,"ls-tree",commit,"--",path).decode().split()
        m.need(len(info)==4 and info[:2]==["100644","blob"] and info[3]==path,"not regular git blob")
        size=int(git("--git-dir",gitroot,"cat-file","-s",incoming));m.need(0<size<=limit,"unexpected blob size")
        return git("--git-dir",gitroot,"cat-file","blob",incoming)
    dist=root/"dist"; (dist/"assets").mkdir(parents=True)
    total=0
    for name,digest in names.items():
        data=blob("play/"+name,m.LIMIT*3-total)
        m.need(m.sha(data)==digest,"immutable source mismatch: "+name)
        total+=len(data); (dist/name).write_bytes(data)
    # Pages intentionally retains historical files. Detect direct references in
    # active HTML/modules/styles to retained files accidentally omitted by QA.
    listed=git("--git-dir",gitroot,"ls-tree","-r","--name-only",commit,"--","play/assets").decode().splitlines()
    m.need(len(listed)<=4096,"public asset inventory exceeds review limit")
    omitted={i[5:] for i in listed if i.startswith("play/assets/") and i[5:] not in names}
    pattern=re.compile(rb"[A-Za-z0-9_-][A-Za-z0-9._-]{0,179}\.(?:js|css|webp|png|jpg|woff2|wasm|json|ogg|mp3|wav|svg)"+rb"(?![A-Za-z0-9._-])")
    omitted_leaf={n.split("/",1)[1].encode() for n in omitted}
    for path in names:
        if path.endswith((".html",".js",".css")):
            m.need(not any(it.group() in omitted_leaf for it in pattern.finditer((dist/path).read_bytes())),"review omitted a referenced public asset")
    def live_file(item):
        name,digest=item
        m.need(m.sha(get("play/"+name,(dist/name).stat().st_size))==digest,"live asset mismatch: "+name)
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool: list(pool.map(live_file,names.items()))
    m.need(blob("updates/latest.txt",2048)==first,"immutable predecessor differs from public one")
    bundle=blob("updates/"+c["previous_version"]+".zip",m.LIMIT)
    m.need(m.sha(bundle)==c["previous_zip_sha256"],"predecessor archive not authenticated")
    m.need(m.sha(get("updates/"+c["previous_version"]+".zip",m.LIMIT))==c["previous_zip_sha256"],"live predecessor archive differs")
    # Refuse to mint a second update for the same runtime.
    import io
    with zipfile.ZipFile(io.BytesIO(bundle)) as z:
        old=z.infolist()
        m.need(len(old)<=m.MAX_FILES and sum(x.file_size for x in old)<=m.LIMIT*3,"invalid predecessor size")
        same=set(z.namelist())==set(names)
        if same:
            for n in names:
                if n!="index.html" and m.sha(z.read(n))!=names[n]: same=False;break
        if same:
            index=z.read("index.html")
            browser=(dist/"index.html").read_bytes().decode().replace("\r\n","\n").replace("\r","\n")
            left,tag,right=browser.partition("</body>")
            same=bool(tag) and index.startswith(left.encode()+b"<!--tow-notes:") and index.endswith((tag+right).encode())
    if c["candidate_enabled"]: m.need(not same,"current runtime already shipped")
    (root/"previous.txt").write_bytes(first)
    m.need(snapshot(c,names,key)==first,"live production changed during snapshot")
    print("OK: immutable public main, all",len(names),"files live, pinned predecessor and entry; no game code executed.")

def final(root,c,names,key,production):
    previous=(root/"previous.txt").read_bytes()
    m.need(snapshot(c,names,key)==previous,"production state changed")
    if production:
        m.need(c["candidate_enabled"],"rehearsal-only release")
        out=root/"candidate"; update=out/"updates"
        version,digest=m.check_pointer((update/"latest.txt").read_bytes(),key)
        m.need(int(version)>int(c["previous_version"]) and {p.name for p in update.iterdir()}=={"latest.txt",version+".zip"} and {p.name for p in out.iterdir()}=={"updates"},"unexpected release layout")
        archive=update/(version+".zip")
        m.need(m.sha(archive.read_bytes())==digest,"candidate archive hash differs")
        with zipfile.ZipFile(archive) as z:
            m.need(z.namelist()==sorted(names),"candidate inventory mismatch")
            for n,d in names.items():
                b=z.read(n)
                expected=m.native_index((root/"dist"/n).read_bytes(),root.parent/"tow-reviewed"/"notes.json") if n=="index.html" else None
                m.need((b==expected if expected is not None else m.sha(b)==d),"candidate content mismatch")
        (out/"release-info.json").write_text(json.dumps({"public_commit":c["public_commit"],"signer_commit":os.environ["GITHUB_SHA"],"manifest_sha256":c["manifest_sha256"],"previous_feed_sha256":m.sha(previous),"version":version,"archive_sha256":digest},indent=2)+"\n")
    print("OK: public source and predecessor still current.")
if __name__=="__main__":
    p=argparse.ArgumentParser();p.add_argument("mode",choices=["snapshot","recheck","production-ready","final"]);a=p.parse_args()
    c,n,k=settings();root=Path(os.environ["RUNNER_TEMP"])/"tow-public"
    if a.mode=="snapshot": prepare(root,c,n,k)
    elif a.mode=="production-ready":
        m.need(c["candidate_enabled"],"reviewed release is rehearsal-only");final(root,c,n,k,False)
    else: final(root,c,n,k,a.mode=="final")
