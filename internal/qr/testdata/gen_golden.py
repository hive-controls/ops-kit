"""Make internal/qr/testdata/golden.json from two independent encoders: python-qrcode and qrcodegen (Nayuki).

Run: python gen_golden.py golden.json, with qrcode==8.3.1 and qrcodegen==1.8.0 installed. It is not part of the
build or the tests; the tests read only golden.json.

Every code is made by both; a code goes into the file only if the two agree module for module. segno 1.6.6 is not
used: it adds a whole 0x00 codeword after the terminator when the bit stream already ends on a codeword boundary
(write_padding_bits: 8 - length % 8 is 8, not 0), which byte mode always does, so it differs from the standard
(ISO/IEC 18004 7.4.10) on every byte-mode code that has pad codewords.
"""
import base64, json, sys
import qrcode
from qrcode.util import QRData, MODE_8BIT_BYTE, MODE_NUMBER
from qrcodegen import QrCode, QrSegment

# Byte capacity at level M, ISO/IEC 18004 Table 7.
CAP = [0, 14, 26, 42, 62, 84, 106, 122, 152, 180, 213, 251, 287, 331]
ID = "0123456789abcdef0123456789abcdef"


def link(n):
    """A link of exactly n bytes; link-shaped (as the enrolment page's) when n allows it."""
    tail = "/approvals/enrol/" + ID
    base = "https://" + "c.example.com" + tail
    if n >= len(base):
        s = "https://" + "c" + "x" * (n - len(base)) + ".example.com" + tail
    else:
        s = ("https://cockpit.example.com/approvals/enrol/" + ID)[:n]
    assert len(s) == n, (n, len(s))
    return s.encode()


def rows_pyqr(q):
    return [[1 if b else 0 for b in row] for row in q.get_matrix()]


def pyqr(data, v, m, mode=MODE_8BIT_BYTE):
    q = qrcode.QRCode(version=v, error_correction=qrcode.constants.ERROR_CORRECT_M, border=0, mask_pattern=m)
    q.add_data(QRData(data, mode=mode))
    q.make(fit=v is None)
    if m is None:  # best_mask_pattern leaves the matrix of the last mask it tried: make the chosen one again
        v, m = q.version, q.best_mask_pattern()
        return pyqr(data, v, m, mode)
    return q.version, m, rows_pyqr(q)


def nayuki(seg, v, m):
    lo, hi = (v, v) if v else (1, 40)
    q = QrCode.encode_segments([seg], QrCode.Ecc.MEDIUM, lo, hi, -1 if m is None else m, False)
    return q.get_version(), q.get_mask(), [[1 if q.get_module(x, y) else 0 for x in range(q.get_size())] for y in range(q.get_size())]


def pack(rows):
    bits = [b for row in rows for b in row]
    out = bytearray((len(bits) + 7) // 8)
    for i, b in enumerate(bits):
        if b:
            out[i >> 3] |= 0x80 >> (i & 7)
    return base64.b64encode(bytes(out)).decode()


problems = []
fixed = []
for v in range(1, 14):
    lo, hi = CAP[v - 1] + 1, CAP[v]
    for m in range(8):
        n = lo + (hi - lo) * m // 7  # mask 0 the shortest data of the version, mask 7 the longest
        data = link(n)
        if v <= 3 and m == 3:
            data = bytes([0xC3, 0xA9, 0x00, 0xFF]) + data[4:]  # bytes outside ASCII
        _, _, a = pyqr(data, v, m)
        _, _, b = nayuki(QrSegment.make_bytes(data), v, m)
        if a != b:
            problems.append(("fixed", v, m, n))
            continue
        fixed.append({"version": v, "mask": m, "data": base64.b64encode(data).decode(), "modules": pack(a)})

# The mask the penalty rules choose: the shortest and longest real link lengths (60 and 316 bytes), each version's
# first and last length on the way, and some lengths in between.
chosen = []
lengths = sorted({60, 61, 76, 100, 140, 200, 250, 300, 316} | {CAP[v] for v in range(4, 13)} | {CAP[v] + 1 for v in range(3, 13)})
import hashlib
HOSTS = ["a.b", "cockpit.example.com", "approvals.cockpit.example.com:8443", "ops.example.com", "c0.example.com:444"]
inputs = [link(n) for n in lengths]
for i in range(40):  # varied links: other hosts and enrolment ids, as the command makes them
    h = hashlib.sha256(b"qr-golden-%d" % i).hexdigest()
    host = HOSTS[i % len(HOSTS)]
    if i >= 25:  # long host names, up to the longest the command accepts (253, and a port)
        label = h[:40]
        host = ".".join([label] * (1 + (i - 25) * 6 // 15))[: 9 + (i - 25) * 16] + ".example.com"
        if i == 39:
            host = ("a" * 63 + ".") * 3 + "b" * 49 + ".example.com"[:12]
            host = host[:253] + ":65535"
    inputs.append(("https://" + host + "/approvals/enrol/" + h[32:64]).encode())
for data in inputs:
    n = len(data)
    pv, pm, a = pyqr(data, None, None)
    nv, nm, b = nayuki(QrSegment.make_bytes(data), None, None)
    rec = {"version": nv, "mask": nm, "data": base64.b64encode(data).decode(), "modules": pack(b)}
    if (pv, pm, a) != (nv, nm, b):
        problems.append(("chosen", n, (pv, pm), (nv, nm)))
        rec["mask_qrcode"], rec["modules_qrcode"] = pm, pack(a)
    chosen.append(rec)

# ISO/IEC 18004 Annex I: "01234567", numeric mode, version 1-M, whose codewords the standard lists.
annex = []
for m in range(8):
    _, _, a = pyqr("01234567", 1, m, mode=MODE_NUMBER)
    _, _, b = nayuki(QrSegment.make_numeric("01234567"), 1, m)
    if a != b:
        problems.append(("annex", m))
        continue
    annex.append({"version": 1, "mask": m, "modules": pack(a)})

json.dump({
    "source": "python-qrcode 8.3.1 and qrcodegen 1.8.0 (Nayuki); each code was made by both and is identical module for module",
    "fixed_mask": fixed, "chosen_mask": chosen, "annex_i": annex,
}, open(sys.argv[1], "w"), indent=1)
print("fixed", len(fixed), "chosen", len(chosen), "annex", len(annex))
print("problems", problems)
print("chosen masks", [(json.loads(json.dumps(c))["version"], c["mask"]) for c in chosen])
