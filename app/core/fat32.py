"""Recover deleted files from a FAT32 volume image (assumes contiguous data)."""
import os, struct

def recover(image, outdir):
    out = []
    with open(image, "rb") as f:
        bs = f.read(512)
        bps, spc, res, nf = struct.unpack("<HBHB", bs[11:17])
        fsz, root = struct.unpack("<I", bs[36:40])[0], struct.unpack("<I", bs[44:48])[0]
        if bs[82:87] != b"FAT32": raise ValueError("Not a FAT32 volume image")
        data, cs = (res + nf*fsz)*bps, bps*spc
        def fat(c):
            f.seek(res*bps + 4*c); return struct.unpack("<I", f.read(4))[0] & 0x0FFFFFFF
        todo, seen = [root], set()
        while todo:
            c = todo.pop()
            while 2 <= c < 0x0FFFFFF7 and c not in seen:
                seen.add(c); f.seek(data + (c-2)*cs); d = f.read(cs)
                for p in range(0, len(d), 32):
                    e = d[p:p+32]
                    if len(e) < 32 or e[0] == 0 or e[11] == 15: continue
                    first = struct.unpack("<H", e[20:22])[0] << 16 | struct.unpack("<H", e[26:28])[0]
                    size = struct.unpack("<I", e[28:32])[0]
                    if e[11] & 16:
                        if e[0] not in (46, 229): todo.append(first)
                    elif e[0] == 229 and first >= 2 and size:
                        name = "".join(chr(x) if chr(x).isalnum() else "_" for x in e[1:11])
                        f.seek(data + (first-2)*cs)
                        path = os.path.join(outdir, f"deleted_{len(out)+1}_{name}")
                        with open(path, "xb") as o: o.write(f.read(min(size, os.path.getsize(image))))
                        out.append((path, first, size, "cluster free" if fat(first) == 0 else "cluster reused"))
                c = fat(c)
    return out
