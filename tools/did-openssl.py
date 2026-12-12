#!/usr/bin/env python3
"""
did-openssl: Client tự động cho DID Registrar (did:cheqd, Client-managed Secret), ký bằng OpenSSL.

Mỗi lệnh đi trọn luồng DIF DID Registration: lần gọi thứ nhất -> đối chiếu nhanh -> ký Ed25519 bằng
`openssl pkeyutl -rawin` -> lần gọi thứ hai (jobId + secret.signingResponse) -> chờ mạng xác nhận.
Chỉ cần python3 và openssl (không cài thêm thư viện).

  create                                    Registrar dựng DID Document từ khóa công khai (cách 1)
  create --self [--multibase] [--service TÊN TYPE ENDPOINT]...
                                            tự soạn DID Document (cách 2); --multibase: Ed25519VerificationKey2020
  create --file doc.json --key khoa.pem     tạo từ tệp DID Document có sẵn (cách 2)
         [--label NHÃN] [--name HỌ_TÊN] [--org TỔ_CHỨC] [--email EMAIL]
  service DID --add TÊN TYPE ENDPOINT[,ENDPOINT2] | --remove TÊN   sửa service, giữ nguyên khóa
  rotate DID [--multibase]                  thay khóa (sinh khóa mới key-N+1, ký bằng khóa mới + khóa cũ)
  deactivate DID                            vô hiệu hóa VĨNH VIỄN
  show DID                                  xem trạng thái, khóa, service, lịch sử; khóa nào có trên máy
  keys                                      liệt kê các DID có khóa trên máy

Tùy chọn chung: --yes (không hỏi xác nhận)
Biến môi trường: DID_API_URL (mặc định http://localhost:8085), DID_OPENSSL_KEYS (mặc định ~/.did-openssl)
Khóa bí mật lưu ở DID_OPENSSL_KEYS/<uuid của DID>/key-N.pem (quyền 600). Không đặt thư mục này trong repo.

Đối chiếu trước khi ký: đúng DID; mọi signingRequest chung một payload, EdDSA;
đúng tập khóa phải ký; DID Document chỉ chứa đúng khóa của mình, controller là chính DID; service đúng như
yêu cầu; payload chứa DID. Sau khi ký, tự xác minh chữ ký bằng khóa công khai trước khi gửi.
"""
import argparse, base64, copy, json, os, re, shutil, subprocess, sys, tempfile, time, uuid
import urllib.error, urllib.parse, urllib.request

API = os.environ.get("DID_API_URL", "http://localhost:8085").rstrip("/")
KEYDIR = os.path.expanduser(os.environ.get("DID_OPENSSL_KEYS", "~/.did-openssl"))
PREFIX = "did:cheqd:testnet:"
OPTIONS = {"network": "testnet", "clientSecretMode": True}
CTX = ["https://www.w3.org/ns/did/v1"]
CTX_2020 = "https://w3id.org/security/suites/ed25519-2020/v1"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
YES = False
SENT = False   # đã gửi lần gọi thứ hai: từ đây không được xóa khóa mới, vì giao dịch có thể đã lên mạng


def info(msg=""): print(msg, file=sys.stderr)
def die(msg): info(f"✘ {msg}"); sys.exit(1)
def frag(kid): return kid.split("#", 1)[1] if "#" in kid else kid


# ------------------------------------------------------------------ HTTP
def http(method, path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(API + path, data=data, method=method,
                                 headers={"Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=120) as r:
            raw = r.read()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read()
        try: return e.code, json.loads(raw)
        except ValueError: return e.code, raw.decode(errors="replace")
    except urllib.error.URLError as e:
        die(f"Không gọi được Registrar {API}: {e.reason}. Kiểm tra DID_API_URL")


def resolve(did):
    st, r = http("GET", "/api/v1/dids/" + urllib.parse.quote(did, safe=":"))
    if st != 200 or not isinstance(r, dict) or not r.get("didDocument"):
        die(f"Không đọc được {did} trên mạng: {r.get('error', {}).get('message') if isinstance(r, dict) else r}")
    if (r.get("didDocumentMetadata") or {}).get("deactivated"): die(f"{did} đã bị vô hiệu hóa")
    return r["didDocument"]


# ------------------------------------------------------------------ khóa (OpenSSL)
def openssl(*args, data=None):
    p = subprocess.run(["openssl", *args], input=data, capture_output=True)
    if p.returncode: die(f"openssl {' '.join(args[:2])}: {p.stderr.decode(errors='replace').strip()}")
    return p.stdout


def keydir(did, create=False):
    d = os.path.join(KEYDIR, did.split(":")[-1])
    if create: os.makedirs(d, mode=0o700, exist_ok=True); os.chmod(KEYDIR, 0o700)
    return d


def pem_of(did, kid): return os.path.join(keydir(did), frag(kid) + ".pem")


def genkey(path):
    openssl("genpkey", "-algorithm", "ed25519", "-out", path)
    os.chmod(path, 0o600)


def raw_pub(pem):
    return openssl("pkey", "-in", pem, "-pubout", "-outform", "DER")[-32:]   # DER Ed25519: 12 byte đầu + 32 byte khóa


def b64url(b): return base64.urlsafe_b64encode(b).decode().rstrip("=")


def b58(b):
    n, s = int.from_bytes(b, "big"), ""
    while n: n, r = divmod(n, 58); s = B58[r] + s
    return "1" * (len(b) - len(b.lstrip(b"\0"))) + s


def unb58(s):
    n = 0
    for c in s:
        if c not in B58: return None
        n = n * 58 + B58.index(c)
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    return b"\0" * (len(s) - len(s.lstrip("1"))) + body


def vm_raw(vm):
    """32 byte khóa Ed25519 của Verification Method (JsonWebKey2020 hoặc Ed25519VerificationKey2020), hoặc None"""
    try:
        if vm.get("type") == "JsonWebKey2020" and (vm.get("publicKeyJwk") or {}).get("crv") == "Ed25519":
            x = vm["publicKeyJwk"]["x"]; raw = base64.urlsafe_b64decode(x + "=" * (-len(x) % 4))
            return raw if len(raw) == 32 else None
        if vm.get("type") == "Ed25519VerificationKey2020" and str(vm.get("publicKeyMultibase", "")).startswith("z"):
            b = unb58(vm["publicKeyMultibase"][1:])
            return b[2:] if b and len(b) == 34 and b[:2] == b"\xed\x01" else None
    except (KeyError, ValueError, TypeError):
        return None
    return None


def make_vm(did, kid, raw, multibase):
    if multibase:
        return {"id": kid, "type": "Ed25519VerificationKey2020", "controller": did, "publicKeyMultibase": "z" + b58(b"\xed\x01" + raw)}
    return {"id": kid, "type": "JsonWebKey2020", "controller": did, "publicKeyJwk": {"kty": "OKP", "crv": "Ed25519", "x": b64url(raw)}}


def sign(pem, payload):
    """Ký Ed25519 (không băm trước) rồi tự xác minh bằng khóa công khai. OpenSSL 3.0 phải đọc dữ liệu từ tệp (-in)."""
    with tempfile.TemporaryDirectory() as t:
        pf, sf, pub = (os.path.join(t, n) for n in ("payload.bin", "sig.bin", "pub.pem"))
        open(pf, "wb").write(payload)
        sig = openssl("pkeyutl", "-sign", "-inkey", pem, "-rawin", "-in", pf)
        open(sf, "wb").write(sig)
        open(pub, "wb").write(openssl("pkey", "-in", pem, "-pubout"))
        ok = subprocess.run(["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub, "-rawin", "-in", pf, "-sigfile", sf],
                            capture_output=True).returncode == 0
    if len(sig) != 64 or not ok: die(f"Chữ ký tạo bằng {pem} không tự xác minh được")
    return base64.b64encode(sig).decode()


# ------------------------------------------------------------------ DID Document
def absol(ref, did): return did + ref if isinstance(ref, str) and ref.startswith("#") else ref
def auth_of(doc): return [absol(a if isinstance(a, str) else a.get("id"), doc["id"]) for a in doc.get("authentication", [])]


def norm_services(doc):
    out = {}
    for s in doc.get("service") or []:
        ep = s.get("serviceEndpoint"); ep = ep if isinstance(ep, list) else [ep]
        out[absol(s.get("id"), doc["id"])] = (s.get("type"), [str(e) for e in ep])
    return out


def describe_services(svcs):
    return [f"  service {frag(i)} ({t}): {', '.join(ep)}" for i, (t, ep) in sorted(svcs.items())] or ["  (không có service)"]


# ------------------------------------------------------------------ một thao tác: 2 lần gọi
def run(op, endpoint, body, did, signers, my_keys=None, services=None, summary=()):
    """signers: tập kid phải ký; my_keys: tập 32 byte khóa được phép có trong DID Document mới; services: service mong đợi"""
    st, r = http("POST", endpoint, body)
    ds = r.get("didState", {}) if isinstance(r, dict) else {}
    if ds.get("state") != "action" or ds.get("action") != "signPayload":
        die(f"Lần gọi thứ nhất ({st}): state={ds.get('state')} {ds.get('reason', '')}: {ds.get('description', r)}")
    job, reqs = r["jobId"], ds["signingRequest"]
    first = next(iter(reqs.values()))
    payload_b64, pdoc = first["serializedPayload"], first.get("payload", {}).get("didDocument")
    errors = []
    if ds.get("did") != did: errors.append(f"Registrar trả DID {ds.get('did')}, không phải {did}")
    if len({x["serializedPayload"] for x in reqs.values()}) != 1: errors.append("Các signingRequest không cùng một serializedPayload")
    if any(x.get("alg") != "EdDSA" for x in reqs.values()): errors.append("Có signingRequest không dùng EdDSA")
    kids = {x["kid"] for x in reqs.values()}
    if kids != set(signers): errors.append(f"Khóa phải ký {sorted(map(frag, kids))}, dự kiến {sorted(map(frag, signers))}")
    if my_keys is not None:
        if not pdoc: errors.append("Không có DID Document trong yêu cầu ký để đối chiếu")
        else:
            got = [vm_raw(vm) for vm in pdoc.get("verificationMethod", [])]
            if None in got or set(got) != set(my_keys) or len(got) != len(my_keys):
                errors.append("DID Document chứa khóa lạ hoặc thiếu khóa của mình")
            if pdoc.get("id") != did or pdoc.get("controller") not in ([did], did): errors.append("id/controller của DID Document không phải chính DID")
            for f in ("keyAgreement", "capabilityInvocation", "capabilityDelegation"):
                if pdoc.get(f): errors.append(f"DID Document có trường {f} không yêu cầu")
            if services is not None and norm_services(pdoc) != services:
                errors.append("service trong DID Document khác với yêu cầu: " + "; ".join(describe_services(norm_services(pdoc))).strip())
    payload = base64.b64decode(payload_b64)
    if did.encode() not in payload: errors.append("Dữ liệu cần ký không chứa DID (kiểm tra sơ bộ)")
    missing = [k for k in kids if not os.path.exists(pem_of(did, k))]
    if missing: errors.append("Không có tệp khóa: " + ", ".join(pem_of(did, k) for k in missing))

    info(f"\n{op.upper()}  {did}\n  jobId {job}")
    for line in summary: info("  " + line)
    info("  ký bằng: " + ", ".join(f"{rid} -> {frag(x['kid'])}" for rid, x in reqs.items()))
    if errors:
        for e in errors: info(f"  ✘ {e}")
        die("Đối chiếu không đạt, không ký. Thao tác vẫn ở trạng thái chờ ký tại Registrar (chưa có gì lên mạng).")
    info("  ✔ đối chiếu đạt")
    if not YES:
        if not sys.stdin.isatty(): die("Không có terminal để hỏi xác nhận; thêm --yes nếu chắc chắn")
        q = "Ký để VÔ HIỆU HÓA VĨNH VIỄN? (y/N) " if op == "deactivate" else "Ký và gửi? (y/N) "
        if input(q).strip().lower() != "y": die("Đã hủy, không ký")

    sr = {rid: {"signature": sign(pem_of(did, x["kid"]), payload), "kid": x["kid"], "alg": "EdDSA"} for rid, x in reqs.items()}
    global SENT
    SENT = True
    st, r = http("POST", endpoint, {"jobId": job, "secret": {"signingResponse": sr}})
    for _ in range(40):
        ds = r.get("didState", {}) if isinstance(r, dict) else {}
        if ds.get("state") != "wait": break
        info("  … chờ mạng cheqd xác nhận"); time.sleep(int(ds.get("waitTime", 3000)) / 1000)
        st, r = http("POST", endpoint, {"jobId": job})
    meta = r.get("didRegistrationMetadata", {}) if isinstance(r, dict) else {}
    if ds.get("state") != "finished":
        die(f"Lần gọi thứ hai ({st}): state={ds.get('state')} {meta.get('error') or ds.get('reason', '')}: {meta.get('errorMessage') or ds.get('description', r)}")
    info(f"  ✔ hoàn tất: khối {meta.get('height')}, giao dịch {meta.get('txHash')}")
    return job, r


def update_body(did, doc):
    return {"did": did, "options": OPTIONS, "secret": {}, "didDocumentOperation": ["setDidDocument"], "didDocument": [doc]}


# ------------------------------------------------------------------ lệnh
def cmd_create(a):
    created_dir = None
    try:
        if a.file:
            if not a.key: die("--file cần --key: tệp khóa bí mật ứng với khóa công khai trong DID Document")
            doc = json.load(open(a.file, encoding="utf-8-sig"))
            if isinstance(doc, list) and len(doc) == 1: doc = doc[0]
            if isinstance(doc, dict) and isinstance(doc.get("didDocument"), dict): doc = doc["didDocument"]
            if re.search(r'"(d|privateKey\w*)"\s*:', json.dumps(doc)): die("Tệp có vẻ chứa khóa bí mật (trường d / privateKey*): không gửi")
            did = doc.get("id") or PREFIX + str(uuid.uuid4()); doc = {**doc, "id": did}
            vms = doc.get("verificationMethod", [])
            if len(vms) != 1: die("Tệp phải có đúng một khóa trong verificationMethod")
            raw = raw_pub(a.key)
            if vm_raw(vms[0]) != raw: die(f"Khóa trong tệp không khớp {a.key}")
            created_dir = keydir(did, True)
            dst = os.path.join(created_dir, frag(absol(vms[0]["id"], did)) + ".pem")
            shutil.copyfile(a.key, dst); os.chmod(dst, 0o600)
            signers, services, how = auth_of(doc), norm_services(doc), f"DID Document từ tệp {a.file}"
        elif a.self:
            did = PREFIX + str(uuid.uuid4()); kid = did + "#key-1"
            created_dir = keydir(did, True); pem = os.path.join(created_dir, "key-1.pem"); genkey(pem); raw = raw_pub(pem)
            doc = {"@context": CTX + ([CTX_2020] if a.multibase else []), "id": did, "controller": [did],
                   "verificationMethod": [make_vm(did, kid, raw, a.multibase)], "authentication": [kid], "assertionMethod": [kid]}
            if a.service:
                doc["service"] = [{"id": f"{did}#{n}", "type": t, "serviceEndpoint": [e.strip() for e in ep.split(",") if e.strip()]} for n, t, ep in a.service]
            signers, services, how = [kid], norm_services(doc), "DID Document tự soạn" + (" (Ed25519VerificationKey2020)" if a.multibase else "")
        else:
            if a.service or a.multibase: die("--service / --multibase chỉ dùng với --self (Registrar dựng mẫu JsonWebKey2020, không có service)")
            with tempfile.TemporaryDirectory() as t:
                tmp = os.path.join(t, "k.pem"); genkey(tmp); raw = raw_pub(tmp)
                st, tpl = http("GET", "/1.0/did-document?publicKeyHex=" + raw.hex())
                if st != 200: die(f"Registrar không dựng được DID Document: {tpl}")
                did, doc = tpl["did"], tpl["didDocument"]
                created_dir = keydir(did, True); shutil.copyfile(tmp, os.path.join(created_dir, "key-1.pem"))
                os.chmod(os.path.join(created_dir, "key-1.pem"), 0o600)
            signers, services, how = [tpl["keyId"]], {}, "Registrar dựng DID Document (GET /1.0/did-document)"
        options = {**OPTIONS, **({"label": a.label} if a.label else {})}
        summary = [how, *describe_services(services)]
        job, _ = run("create", "/1.0/create?method=cheqd", {"options": options, "secret": {}, "didDocument": doc},
                     did, signers, my_keys={raw}, services=services, summary=summary)
        created_dir = None   # đã lên mạng: giữ khóa
    finally:
        if created_dir and os.path.isdir(created_dir):
            if SENT: info(f"  ! giữ lại khóa ở {created_dir}: đã gửi chữ ký, hãy kiểm tra DID bằng lệnh show trước khi xóa")
            else: shutil.rmtree(created_dir, ignore_errors=True)   # chưa gửi chữ ký: bỏ khóa chưa từng lên mạng
    owner = {k: v for k, v in (("fullName", a.name), ("organization", a.org), ("email", a.email)) if v}
    if owner:
        st, r = http("PUT", f"/api/v1/did-operations/{job}/owner", owner)
        info("  ✔ đã lưu thông tin chủ thể tại ứng dụng" if st == 200 else f"  ! không lưu được thông tin chủ thể: {r}")
    info(f"  khóa bí mật: {keydir(did)}")
    print(did)


def cmd_service(a):
    did = a.did; cur = resolve(did); new = copy.deepcopy(cur)
    svcs = {absol(s["id"], did): s for s in new.get("service") or []}
    for n, t, ep in a.add or []:
        sid = f"{did}#{n}"; s = dict(svcs.get(sid, {}))
        s.update({"id": sid, "type": t, "serviceEndpoint": [e.strip() for e in ep.split(",") if e.strip()]}); svcs[sid] = s
    for n in a.remove or []:
        if f"{did}#{n}" not in svcs: die(f"Không có service {n}")
        svcs.pop(f"{did}#{n}")
    if svcs: new["service"] = list(svcs.values())
    else: new.pop("service", None)
    before, after = norm_services(cur), norm_services(new)
    if before == after: die("Không có thay đổi service nào")
    changes = ([f"+ thêm {frag(i)} ({t}): {', '.join(e)}" for i, (t, e) in after.items() if i not in before]
               + [f"~ sửa {frag(i)}: {', '.join(before[i][1])} -> {', '.join(e)}" for i, (t, e) in after.items() if i in before and before[i] != (t, e)]
               + [f"- gỡ {frag(i)}" for i in before if i not in after])
    keys = {vm_raw(vm) for vm in cur["verificationMethod"]}
    run("update", "/1.0/update", update_body(did, new), did, auth_of(cur), my_keys=keys, services=after,
        summary=["sửa service, giữ nguyên khóa", *changes])


def cmd_rotate(a):
    did = a.did; cur = resolve(did)
    n = max([int(m.group(1)) for vm in cur["verificationMethod"] if (m := re.search(r"#key-(\d+)$", vm["id"]))] or [0]) + 1
    kid = f"{did}#key-{n}"; pem = pem_of(did, kid); keydir(did, True)
    if os.path.exists(pem): die(f"{pem} đã tồn tại")
    genkey(pem); raw = raw_pub(pem)
    try:
        if a.multibase:
            new = {k: v for k, v in cur.items() if k not in ("verificationMethod", "authentication", "assertionMethod")}
            new["@context"] = list(dict.fromkeys((cur.get("@context") or CTX) + [CTX_2020]))
            new.update({"verificationMethod": [make_vm(did, kid, raw, True)], "authentication": [kid], "assertionMethod": [kid]})
            how = "thay khóa, khóa mới Ed25519VerificationKey2020 (tự soạn)"
        else:
            st, tpl = http("GET", f"/1.0/did-document?publicKeyHex={raw.hex()}&did={urllib.parse.quote(did, safe=':')}")
            if st != 200: die(f"Registrar không dựng được mẫu thay khóa: {tpl}")
            if tpl["keyId"] != kid: die(f"Registrar đặt id khóa mới {tpl['keyId']}, dự kiến {kid}")
            new, how = tpl["didDocument"], "thay khóa, mẫu do Registrar dựng (JsonWebKey2020)"
        old = auth_of(cur)
        run("update", "/1.0/update", update_body(did, new), did, [kid, *old], my_keys={raw}, services=norm_services(cur),
            summary=[how, f"thêm {frag(kid)}, gỡ {', '.join(map(frag, old))} (ký bằng cả hai)", *describe_services(norm_services(cur))])
    except SystemExit:
        if SENT: info(f"  ! giữ lại {pem}: đã gửi chữ ký, hãy kiểm tra DID bằng lệnh show trước khi xóa")
        elif os.path.exists(pem): os.remove(pem)   # chưa gửi chữ ký: bỏ khóa mới chưa từng lên mạng
        raise
    info(f"  khóa {', '.join(map(frag, old))} không còn hiệu lực; khóa mới: {pem}")


def cmd_deactivate(a):
    did = a.did; cur = resolve(did)
    run("deactivate", "/1.0/deactivate", {"did": did, "options": OPTIONS, "secret": {}}, did, auth_of(cur),
        summary=["DID đã vô hiệu hóa không thể cập nhật hay kích hoạt lại"])


def cmd_show(a):
    st, d = http("GET", f"/api/v1/dids/{urllib.parse.quote(a.did, safe=':')}/details")
    if st != 200: die(f"{st}: {d}")
    doc = (d.get("ledger") or {}).get("didDocument") or {}; md = (d.get("ledger") or {}).get("didDocumentMetadata") or {}
    print(f"{a.did}  [{'DEACTIVATED' if md.get('deactivated') else 'ACTIVE' if doc else 'KHÔNG CÓ TRÊN MẠNG'}]  versionId {md.get('versionId')}")
    for vm in doc.get("verificationMethod", []):
        have = "có khóa trên máy" if os.path.exists(pem_of(a.did, vm["id"])) else "không có khóa trên máy"
        print(f"  {frag(vm['id'])}  {vm.get('type')}  {have}")
    print("\n".join(describe_services(norm_services(doc)) if doc else []))
    for o in d.get("operations", []): print(f"  {str(o.get('operationType')):10} {str(o.get('state')):10} khối {o.get('txHeight')}")


def cmd_keys(a):
    if not os.path.isdir(KEYDIR): print("(chưa có khóa)"); return
    for u in sorted(os.listdir(KEYDIR)):
        d = os.path.join(KEYDIR, u)
        if os.path.isdir(d): print(f"{PREFIX}{u}  {' '.join(sorted(f for f in os.listdir(d) if f.endswith('.pem')))}")


def main():
    global YES
    p = argparse.ArgumentParser(prog="did-openssl", description="Client tự động cho DID Registrar, ký bằng OpenSSL",
                                formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__)
    p.add_argument("--yes", action="store_true", help="không hỏi xác nhận trước khi ký")
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("--self", action="store_true"); c.add_argument("--multibase", action="store_true")
    c.add_argument("--file"); c.add_argument("--key"); c.add_argument("--service", nargs=3, action="append", metavar=("TÊN", "TYPE", "ENDPOINT"))
    for o in ("--label", "--name", "--org", "--email"): c.add_argument(o)
    s = sub.add_parser("service"); s.add_argument("did"); s.add_argument("--add", nargs=3, action="append", metavar=("TÊN", "TYPE", "ENDPOINT"))
    s.add_argument("--remove", action="append", metavar="TÊN")
    r = sub.add_parser("rotate"); r.add_argument("did"); r.add_argument("--multibase", action="store_true")
    for n in ("deactivate", "show"): sub.add_parser(n).add_argument("did")
    sub.add_parser("keys")
    a = p.parse_args(); YES = a.yes
    if shutil.which("openssl") is None: die("Không tìm thấy openssl")
    {"create": cmd_create, "service": cmd_service, "rotate": cmd_rotate, "deactivate": cmd_deactivate,
     "show": cmd_show, "keys": cmd_keys}[a.cmd](a)


if __name__ == "__main__":
    main()
