#!/usr/bin/env python3
"""Offline test of prepare-cloud-update.py with a throwaway identity; no production credential, network, or publication."""
import argparse
import base64
import datetime
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import patch

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

here = Path(__file__).resolve().parent
sys.dont_write_bytecode=True
spec = importlib.util.spec_from_file_location("tow_cloud_update",here/"prepare-cloud-update.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

def checked(value, text):
    if not value:
        raise AssertionError(text)

def rejects(label, fn):
    try:
        fn()
    except (ValueError,TypeError,OSError,InvalidSignature):
        print("PASS reject",label)
        return
    raise AssertionError("incorrectly accepted: "+label)

def run(dist, tmp):
    if dist is None:
        dist=tmp/"dist"
        (dist/"assets").mkdir(parents=True)
        (dist/"index.html").write_bytes(b"<body>browser</body>")
        (dist/"assets"/"demo-1.js").write_bytes(b"globalThis.example = 1;")
    accepted={p.relative_to(dist).as_posix():m.sha(p.read_bytes()) for p in sorted(dist.rglob("*")) if p.is_file()}
    manifest=tmp/"manifest.json"
    manifest.write_text(json.dumps(accepted,indent=2,ensure_ascii=False)+"\n",encoding="utf-8")
    secret=tmp/"fixture-signer"
    secret.mkdir(mode=0o700)
    pw=b"only-temporary-fixture"
    private=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"FIXTURE-NOT-PRODUCTION")])
    now=datetime.datetime.now(datetime.timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(private.public_key())
          .serial_number(12345).not_valid_before(now-datetime.timedelta(minutes=1))
          .not_valid_after(now+datetime.timedelta(days=1)).sign(private,hashes.SHA256()))
    (secret/"preview.p12").write_bytes(pkcs12.serialize_key_and_certificates(
        b"towthrow", private, cert, None, serialization.BestAvailableEncryption(pw)))
    (secret/"password").write_bytes(pw+b"\n")
    der=cert.public_bytes(serialization.Encoding.DER)
    spki=private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
    old=tmp/"previous.txt"
    data=b"tow-v1 1798616210463 "+b"1"*64
    old.write_bytes(data+b" "+base64.b64encode(private.sign(data,padding.PKCS1v15(),hashes.SHA256())))
    folder=tmp/"TEST-ONLY-NEVER-PUBLISH"
    args=argparse.Namespace(dist=dist,signer_dir=secret,output=folder,manifest=manifest,
        manifest_sha256=m.sha(manifest.read_bytes()),cert_sha256=m.sha(der),
        previous_feed=old,version="1798616210464",notes=tmp/"notes.json")
    notes={"version":"1.14","ru":["В гараже больше не мерцает кузов."],
                         "en":["The parked vehicle body no longer flickers."]}
    args.notes.write_text(json.dumps(notes,ensure_ascii=False),encoding="utf8")
    rejects("production CLI does not accept a replacement certificate",lambda:m.main(args))
    checked(not folder.exists(),"production rejection left output")
    # Only this isolated Python test process substitutes pins. Production CLI has no test mode.
    patchers=[patch.object(m,"PRODUCTION_CERT_SHA256",m.sha(der)),patch.object(m,"PRODUCTION_SPKI_SHA256",m.sha(spki))]
    def changed(**kw): return argparse.Namespace(**(vars(args)|kw))
    with patchers[0],patchers[1]:
        rejects("stale signed revision",lambda:m.main(changed(version="1798616210463")))
        rejects("accepted manifest hash mismatch",lambda:m.main(changed(manifest_sha256="0"*64)))
        bad=tmp/"bad-signed.txt";bad.write_bytes(old.read_bytes().replace(b" 1798616210463 ",b" 1798616210462 "))
        rejects("previous pointer signature",lambda:m.main(changed(previous_feed=bad)))
        badm=tmp/"invalid-manifest.json"
        for label, recipe in [
            ("unapproved path",dict(accepted)|{"not-an-asset": "a"*64}),
            ("reserved filename",dict(accepted)|{"assets/NUL.png": "a"*64}),
            ("ambiguous case",dict(accepted)|{"assets/X.png":"a"*64,"assets/x.png":"b"*64}),
            ("extra manifest file",dict(accepted)|{"assets/missing.webp":"b"*64}),
            ("changed asset digest",dict(accepted)|{"index.html":"0"*64}),
        ]:
            badm.write_text(json.dumps(recipe),"utf-8")
            rejects(label,lambda:m.source_files(dist,badm,m.sha(badm.read_bytes())))
        for marker in (b"<!--tow-notes:",b"dialog.tow-update",b"const mobileBootCheck"):
            rejects("already patched entry",lambda:m.native_index(marker+b"</body>",args.notes))
        checked(not folder.exists(),"failed check left release directory")
        m.main(args)
        rejects("existing output",lambda:m.main(args))
    bundle=folder/"updates"/(args.version+".zip")
    ptr=folder/"updates/latest.txt"
    checked({p.relative_to(folder).as_posix() for p in folder.rglob("*") if p.is_file()}==
            {"updates/latest.txt","updates/"+args.version+".zip"},"unexpected output artifact")
    checked(m.check_pointer(ptr.read_bytes(),private.public_key())==(args.version,m.sha(bundle.read_bytes())),"pointer/digest")
    with zipfile.ZipFile(bundle) as z:
        checked(set(z.namelist())==set(accepted),"file inventory")
        for nm,digest in accepted.items():
            body=z.read(nm)
            if nm!="index.html":
                checked(m.sha(body)==digest,"asset bytes")
            else:
                marker=b"<!--tow-notes:"+base64.b64encode(json.dumps(notes,ensure_ascii=False).encode())+b"-->"
                checked(body.count(marker)==1 and body.count(m.READY.encode())==1 and
                        body.count((here/"update-card.html").read_text("utf8").encode())==1,"native index markers")
                original=(dist/"index.html").read_bytes()
                suffix=marker+(here/"update-card.html").read_bytes()+m.READY.encode()
                # package.py reads HTML as normalized text.
                checked(body.replace(suffix,b"").decode()==original.decode().replace("\r\n","\n").replace("\r","\n"),"original HTML")
    print("PASS verified signed archive, exact dist and notification card:",len(accepted),"files",bundle.stat().st_size,"bytes")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__);p.add_argument("--dist",type=Path)
    opt=p.parse_args()
    with tempfile.TemporaryDirectory(prefix="tow-test-only-") as root:
        run(opt.dist.resolve() if opt.dist else None,Path(root))
