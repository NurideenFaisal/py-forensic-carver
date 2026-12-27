import hashlib, io, os, random, struct, sys, tempfile, threading, time, zipfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from PIL import Image
from core import carving, fat32, agentlog
random.seed(1); H = lambda b: hashlib.sha256(b).hexdigest()
def noise(n): return bytes(random.randrange(200) for _ in range(n))
def img(fmt):
    b = io.BytesIO(); Image.frombytes("RGB", (60, 60), random.randbytes(10800)).save(b, fmt); return b.getvalue()
def zipped():
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z: z.writestr("a.bin", random.randbytes(6000))
    return b.getvalue()
def run(data, kinds):
    d = tempfile.mkdtemp(); p = d + "/i.raw"; open(p, "wb").write(data); rows = []; t = time.time()
    carving.carve(p, d, kinds, threading.Event(), lambda k, v: k == "file" and rows.append(v))
    return rows, time.time() - t
def split(x): h = len(x)//1024*512; return x[:h] + noise(2048) + x[h:]
pad = lambda x: x + noise(-len(x) % 512)
cases = {"JPEG": img("JPEG"), "PNG": img("PNG"), "BMP": img("BMP"), "ZIP": zipped()}
for k, x in cases.items():
    for label, body in (("contiguous", x), ("two fragments", split(x))):
        rows, t = run(noise(4096) + pad(body) + noise(4096), [k])
        ok = sum(r[4] == H(x) for r in rows)
        print(f"{k}|{label}|{'exact' if ok else 'wrong output' if rows else 'rejected'}|{t:.3f}")
big = noise(20*1024*1024) + b"".join(pad(x) for x in cases.values())
rows, t = run(big, list(cases)); ok = sum(r[4] in map(H, cases.values()) for r in rows)
print(f"BENCH|precision {ok}/{len(rows)}|recall {ok}/4|{len(big)/1048576/t:.0f} MB/s")
for r in (17, 18): print("CASE", r, agentlog.evaluate(os.path.join(os.path.dirname(__file__), f"case_R{r}.json"))[0])
# minimal hand-built FAT32 volume with one deleted file
v = bytearray(512*8); v[11:17] = struct.pack("<HBHB", 512, 1, 1, 1); v[36:40] = struct.pack("<I", 1)
v[44:48] = struct.pack("<I", 2); v[82:87] = b"FAT32"; v[520:524] = struct.pack("<I", 0x0FFFFFFF)
e = bytearray(32); e[:11] = b"\xe5ILE    TXT"; e[26:28] = struct.pack("<H", 3); e[28:32] = struct.pack("<I", 5)
v[1024:1056] = e; v[1536:1541] = b"hello"
d = tempfile.mkdtemp(); open(d+"/f.img", "wb").write(v); got = fat32.recover(d+"/f.img", d)
print("FAT32", "PASS" if open(got[0][0], "rb").read() == b"hello" else "FAIL")
