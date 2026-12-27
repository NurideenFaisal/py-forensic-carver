"""Validated carving and two-fragment gap carving."""
import hashlib, io, mmap, os, struct, time, zipfile, zlib

def v_png(b):
    """Return length if every chunk CRC is correct, else None."""
    p = 8
    while p + 12 <= len(b):
        n = struct.unpack(">I", b[p:p+4])[0]; end = p + 12 + n
        if end > len(b) or zlib.crc32(b[p+4:end-4]) != struct.unpack(">I", b[end-4:end])[0]: return None
        if b[p+4:p+8] == b"IEND": return end
        p = end

def v_zip(b):
    i = b.find(b"PK\x05\x06")
    while 0 <= i <= len(b) - 22:
        size, off, com = struct.unpack("<IIH", b[i+12:i+22])
        if off + size == i:  # end record belongs to this archive, not a nested one
            try:
                with zipfile.ZipFile(io.BytesIO(b[:i+22+com])) as z:
                    return i+22+com if z.testzip() is None else None
            except Exception: return None
        i = b.find(b"PK\x05\x06", i+1)

def v_jpeg(b):
    from PIL import Image
    p = 2
    while p + 4 <= len(b) and b[p] == 255 and b[p+1] != 0xDA:
        p += 2 + struct.unpack(">H", b[p+2:p+4])[0]
    e = b.find(b"\xff\xd9", p)
    if p + 4 > len(b) or b[p] != 255 or e < 0: return None
    try: Image.open(io.BytesIO(b[:e+2])).load()
    except Exception: return None
    return e + 2

def v_bmp(b):
    if len(b) < 54: return None
    size, _, off, hdr = struct.unpack("<IIII", b[2:18])
    return size if hdr in (40, 108, 124) and 54 <= off < size <= len(b) else None

def v_pdf(b):
    nxt = b.find(b"%PDF-", 5)
    e = b.rfind(b"%%EOF", 0, nxt if nxt > 0 else len(b))
    return e + 5 if e > 0 else None

# type: signature, validator, status when it passes
TYPES = {"JPEG": (b"\xff\xd8\xff", v_jpeg, "Decodes (check visually)"),
         "PNG": (b"\x89PNG\r\n\x1a\n", v_png, "Validated (CRC)"),
         "ZIP": (b"PK\x03\x04", v_zip, "Validated (CRC)"),
         "BMP": (b"BM", v_bmp, "Header consistent"),
         "PDF": (b"%PDF-", v_pdf, "Footer found")}

def gap_carve(b, kind, cluster=512):
    """b starts at the header. Remove one run of clusters until CRCs pass."""
    footer, extra = {"PNG": (b"IEND\xaeB`\x82", 8), "ZIP": (b"PK\x05\x06", 22)}[kind]
    f = b.find(footer)
    if f < 0: return None
    end = f + extra
    for gap in range(cluster, end, cluster):
        for cut in range(cluster, end - gap, cluster):
            c = b[:cut] + b[cut+gap:end]
            if TYPES[kind][1](c) == len(c): return c

def carve(source, outdir, kinds, stop, emit, cluster=512):
    size = os.path.getsize(source); count = 0; began = time.time()
    if not size: return
    with open(source, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        for k in [k for k in kinds if k in TYPES]:
            sig, check, label = TYPES[k]; i = m.find(sig)
            while i >= 0 and not stop.is_set():
                b = m[i:i + 20*1024*1024]; n = check(b); data = None; skip = 1
                if n: data, status, skip = b[:n], label, n
                elif k in ("PNG", "ZIP"):
                    data = gap_carve(b[:256*1024], k, cluster); status = "Recovered by gap carving"
                if data:
                    count += 1; name = f"recovered_{count:04d}.{k.lower()}"
                    with open(os.path.join(outdir, name), "xb") as o: o.write(data)
                    emit("file", [name, k, i, len(data), hashlib.sha256(data).hexdigest(), status])
                else: emit("log", f"Rejected {k} candidate at offset {i}")
                emit("progress", (i/size, i/1048576/max(time.time()-began, .001), count))
                i = m.find(sig, i + skip)
    emit("progress", (1, size/1048576/max(time.time()-began, .001), count))
