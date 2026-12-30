#!/usr/bin/env python3
"""Prepare (do not publish) an authenticated game-content update for existing Tow & Throw shells."""
import argparse
import base64
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import zipfile
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

HERE = Path(__file__).resolve().parent
# Verified on the published Android APK certificate and the public updater key in classes.dex.
PRODUCTION_CERT_SHA256 = "94ae9b8c0c8a14c4b85214332c58bce075827527e9df0168f5f2b221061e10b9"
PRODUCTION_SPKI_SHA256 = "8efb8ba3284232bec416c2b1207d71af9d36243cc0bd1b57fb203b70330d95b6"
LIMIT = 16 * 1024 * 1024    # identical to delivery/{Updates.cs,android/Updates.java}
MAX_FILES = 1024           # publisher ceiling in addition to the receivers' size limits
HEX = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"index[.]html|assets/[a-zA-Z0-9_-][a-zA-Z0-9._-]*")
RESERVED = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?", re.I)
READY = """<script>
   const mobileBootCheck=setInterval(()=>{
    if(document.querySelector('.lobby[open] .launch,.wait44,.turn44,.game-controls-scope .navigator:not([hidden])')){
     clearInterval(mobileBootCheck);document.title='TowThrowReady';
    }
   },350);
   </script>"""

def need(test, message):
    if not test:
        raise ValueError(message)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def distinct(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate JSON key")
        result[key] = value
    return result

def safe_name(name):
    leaf = name.rsplit("/", 1)[-1]
    return (NAME.fullmatch(name) and len(leaf) <= 180 and
            not leaf.endswith(".") and not RESERVED.fullmatch(leaf))

def check_pointer(raw, public_key):
    need(len(raw) <= 2048, "oversized feed")
    line = raw.decode("ascii").strip()
    match = re.fullmatch(r"tow-v1 ([1-9][0-9]{12}) ([0-9a-f]{64}) ([A-Za-z0-9+/]+=*)", line)
    need(match, "invalid tow-v1 feed")
    version, digest, signature = match.groups()
    public_key.verify(base64.b64decode(signature, validate=True),
                      line.rsplit(" ", 1)[0].encode("ascii"),
                      padding.PKCS1v15(), hashes.SHA256())
    return version, digest

def source_files(dist, manifest, expected):
    need(HEX.fullmatch(expected), "invalid accepted manifest fingerprint")
    raw = manifest.read_bytes()
    need(len(raw) <= 1024 * 1024 and sha(raw) == expected, "accepted manifest fingerprint mismatch")
    wanted = json.loads(raw, object_pairs_hook=distinct)
    need(isinstance(wanted, dict) and 2 <= len(wanted) <= MAX_FILES and "index.html" in wanted,
         "invalid manifest file set")
    need(all(safe_name(n) and isinstance(v,str) and HEX.fullmatch(v) for n,v in wanted.items()),
         "invalid manifest entry")
    need(len({n.casefold() for n in wanted}) == len(wanted), "case-insensitive collision")
    found, total = {}, 0
    for p in dist.rglob("*"):
        n = p.relative_to(dist).as_posix()
        mode = p.lstat().st_mode
        if stat.S_ISDIR(mode):
            need(n == "assets", "unexpected directory")
            continue
        need(stat.S_ISREG(mode) and n in wanted, "unexpected file, link, or special object")
        size = p.stat().st_size
        need(total + size <= LIMIT * 3, "dist too large")
        with p.open("rb") as f:
            data = f.read(size + 1)
        need(len(data) == size and sha(data) == wanted[n], "dist file content mismatch: " + n)
        total += size
        found[n] = data
    need(found.keys() == wanted.keys(), "missing accepted file")
    return found

def native_index(data, notes_file):
    notes = json.loads(notes_file.read_text("utf8"), object_pairs_hook=distinct)
    need(isinstance(notes,dict) and set(notes) == {"version","ru","en"}, "invalid release notes fields")
    version = notes.get("version")
    need(isinstance(version,str) and re.fullmatch(r"[0-9]+\.[0-9]+",version),"invalid release version")
    for lang in ("ru","en"):
        entries = notes.get(lang)
        need(isinstance(entries,list) and 1 <= len(entries) <= 4 and
             all(isinstance(s,str) and 0 < len(s.strip()) <= len(s) <= 180 and s.isprintable() for s in entries), "invalid release notes")
    encoded = base64.b64encode(json.dumps(notes,ensure_ascii=False).encode()).decode()
    need(len(encoded) <= 8192, "release notes too long")
    # Match package.py's text-mode reading on all platforms.
    page = data.decode("utf8").replace("\r\n","\n").replace("\r","\n")
    need(page.count("</body>") == 1 and not any(x in page for x in ("<!--tow-notes:","dialog.tow-update","const mobileBootCheck")), "not a clean browser entry point")
    return page.replace("</body>","<!--tow-notes:"+encoded+"-->"+
                        (HERE/"update-card.html").read_text("utf8")+READY+"</body>").encode()

def main(a):
    dist, signer, dest = a.dist.resolve(strict=True), a.signer_dir.resolve(strict=True), a.output.absolute()
    parent = dest.parent.resolve(strict=True)
    dest = parent/dest.name
    need(not os.path.lexists(dest) and dist.is_dir() and signer.is_dir(), "expected new output, dist and signer directory")
    for protected in (signer, dist):
        need(protected != dest and protected not in dest.parents and dest not in protected.parents,
             "output overlaps inputs")
    need(signer != dist and signer not in dist.parents and dist not in signer.parents, "signer overlaps dist")
    for n in ("preview.p12","password"):
        need(stat.S_ISREG((signer/n).lstat().st_mode), "missing signer input or unexpected symlink")
    need(re.fullmatch(r"[1-9][0-9]{12}",a.version), "invalid build number")
    need(a.cert_sha256 == PRODUCTION_CERT_SHA256, "certificate fingerprint must match immutable production anchor")
    # Only the public certificate is returned. The password itself is never an argument.
    der = subprocess.run(["keytool","-exportcert","-alias","towthrow","-keystore",str(signer/"preview.p12"),
                          "-storepass:file",str(signer/"password")],check=True,capture_output=True).stdout
    need(sha(der) == a.cert_sha256, "signer differs from trusted installed APK certificate")
    key = x509.load_der_x509_certificate(der).public_key()
    need(isinstance(key,rsa.RSAPublicKey),"pinned certificate does not contain RSA key")
    spki = key.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    need(sha(spki) == PRODUCTION_SPKI_SHA256, "public key differs from installed game updater")
    previous, _ = check_pointer(a.previous_feed.read_bytes(), key)
    need(int(a.version) > int(previous), "version must advance beyond verified prior feed")
    payload = source_files(dist,a.manifest,a.manifest_sha256)
    payload["index.html"] = native_index(payload["index.html"],a.notes)
    need(sum(map(len,payload.values())) <= LIMIT*3, "native dist too large")
    with tempfile.TemporaryDirectory(prefix=".tow-stage-",dir=parent) as work:
        stage = Path(work)
        publish = stage/"site"
        updates = publish/"updates"
        updates.mkdir(parents=True)
        bundle = updates/(a.version+".zip")
        with zipfile.ZipFile(bundle,"x") as archive:
            for n,data in sorted(payload.items()):
                entry = zipfile.ZipInfo(n,date_time=(1980,1,1,0,0,0))
                entry.external_attr = 0o100644 << 16
                archive.writestr(entry,data,compress_type=zipfile.ZIP_DEFLATED,compresslevel=6)
        need(bundle.stat().st_size <= LIMIT, "compressed bundle too large")
        with zipfile.ZipFile(bundle) as archive:
            need(archive.namelist() == sorted(payload) and
                 all(archive.read(n) == data for n,data in payload.items()), "archive verification failed")
        digest = sha(bundle.read_bytes())
        subprocess.run(["java",str(HERE/"Sign.java"),str(signer),str(stage),a.version,digest],
                       check=True,capture_output=True)
        need(check_pointer((updates/"latest.txt").read_bytes(),key) == (a.version,digest),
             "signed descriptor does not describe the verified archive")
        need(not os.path.lexists(dest), "output created during preparation")
        publish.rename(dest)
    print(f"Prepared {a.version}: {len(payload)} files, ZIP SHA-256 {digest}. Not published.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("dist","manifest","previous-feed","signer-dir","output"):
        parser.add_argument("--"+name,required=True,type=Path)
    parser.add_argument("--notes",required=True,type=Path,help="reviewed game-data release notes JSON; no shell version bump needed")
    for name in ("manifest-sha256","cert-sha256","version"):
        parser.add_argument("--"+name,required=True)
    try:
        main(parser.parse_args())
    except (ValueError,TypeError,OSError,InvalidSignature,subprocess.CalledProcessError) as err:
        # Never echo tool output or credential inputs.
        reason = str(err) if type(err) is ValueError else type(err).__name__
        parser.exit(1,f"Preparation stopped: {reason}\n")
