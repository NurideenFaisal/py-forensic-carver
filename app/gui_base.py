"""CarveGUI - forensic file carving tool."""
import csv, hashlib, os, queue, struct, threading, time
from datetime import datetime
from tkinter import filedialog, messagebox, ttk
import customtkinter as ctk

CHUNK = 1024 * 1024
MB = 1024 * 1024
# type: (header signatures, extension, maximum size)
SIGS = {
    "JPEG": ([b"\xff\xd8\xff"], "jpg", 20 * MB),
    "PNG": ([b"\x89PNG\r\n\x1a\n"], "png", 20 * MB),
    "PDF": ([b"%PDF-"], "pdf", 50 * MB),
    "ZIP": ([b"PK\x03\x04"], "zip", 100 * MB),
    "GIF": ([b"GIF87a", b"GIF89a"], "gif", 10 * MB),
}
FIELDS = ["Name", "Type", "Offset", "Size", "SHA-256", "Status"]


def find(f, start, marker, limit):
    """Offset of marker in [start, limit), or -1. Reads in chunks."""
    f.seek(start)
    pos, tail = start, b""
    while pos < limit:
        data = f.read(min(CHUNK, limit - pos))
        if not data:
            break
        buf = tail + data
        i = buf.find(marker)
        if i >= 0:
            return pos - len(tail) + i
        pos += len(data)
        tail = buf[-(len(marker) - 1):]
    return -1


def jpeg_scan_start(f, off):
    """Skip header segments so an embedded thumbnail's end marker is ignored."""
    pos = off + 2
    while True:
        f.seek(pos)
        h = f.read(4)
        if len(h) < 4 or h[0] != 0xFF:
            return off + 2
        if h[1] == 0xDA:  # start of scan
            return pos
        pos += 2 + struct.unpack(">H", h[2:])[0]


def gif_end(f, off, limit):
    """Walk the GIF blocks to the trailer; -1 if broken or too long."""
    def table(flags):
        if flags & 0x80:
            f.seek(3 * (2 << (flags & 7)), 1)

    def sub_blocks():
        while (n := f.read(1)) and n[0] and f.tell() < limit:
            f.seek(n[0], 1)

    f.seek(off + 6)
    head = f.read(7)
    if len(head) < 7:
        return -1
    table(head[4])
    while f.tell() < limit:
        tag = f.read(1)
        if tag == b";":
            return f.tell()
        if tag == b"!":
            f.read(1)
        elif tag == b",":
            desc = f.read(9)
            if len(desc) < 9:
                break
            table(desc[8])
            f.read(1)
        else:
            break
        sub_blocks()
    return -1


def find_end(f, kind, off, size):
    """Return (end offset, status)."""
    limit = min(size, off + SIGS[kind][2])
    end = -1
    if kind == "JPEG":
        i = find(f, jpeg_scan_start(f, off), b"\xff\xd9", limit)
        end = i + 2 if i >= 0 else -1
    elif kind == "PNG":
        i = find(f, off, b"IEND\xaeB`\x82", limit)
        end = i + 8 if i >= 0 else -1
    elif kind == "PDF":
        # take the last %%EOF before the next PDF begins
        nxt = find(f, off + 5, b"%PDF-", limit)
        stop = nxt if nxt >= 0 else limit
        i = find(f, off, b"%%EOF", stop)
        while i >= 0:
            end = i + 5
            i = find(f, end, b"%%EOF", stop)
    elif kind == "ZIP":
        i = find(f, off, b"PK\x05\x06", limit)
        if i >= 0:
            f.seek(i + 20)
            raw = f.read(2)
            if len(raw) == 2:
                end = min(size, i + 22 + struct.unpack("<H", raw)[0])
    else:  # GIF
        end = gif_end(f, off, limit)
    return (end, "Complete") if end >= 0 else (limit, "Truncated")


def sha256_file(path, stop):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while data := f.read(CHUNK):
            if stop.is_set():
                return None
            h.update(data)
    return h.hexdigest()


def save(f, start, end, path):
    h = hashlib.sha256()
    f.seek(start)
    left = end - start
    with open(path, "xb") as out:  # never overwrite
        while left > 0:
            data = f.read(min(CHUNK, left))
            if not data:
                break
            out.write(data)
            h.update(data)
            left -= len(data)
    return h.hexdigest()


def carve(source, outdir, kinds, stop, emit):
    size = os.path.getsize(source)
    overlap = max(len(s) for k in kinds for s in SIGS[k][0]) - 1
    last_end = dict.fromkeys(kinds, 0)  # skips entries inside a carved file
    count, pos, tail, began = 0, 0, b"", time.time()
    with open(source, "rb") as scan, open(source, "rb") as reader:
        while not stop.is_set() and (data := scan.read(CHUNK)):
            buf, base = tail + data, pos - len(tail)
            hits = []
            for k in kinds:
                for sig in SIGS[k][0]:
                    i = buf.find(sig)
                    while i >= 0:
                        if i + len(sig) > len(tail):  # not seen last chunk
                            hits.append((base + i, k))
                        i = buf.find(sig, i + 1)
            for off, k in sorted(hits):
                if stop.is_set():
                    break
                if off < last_end[k]:
                    continue
                emit("log", f"Found {k} at offset {off}")
                end, status = find_end(reader, k, off, size)
                count += 1
                name = f"recovered_{count:04d}.{SIGS[k][1]}"
                digest = save(reader, off, end, os.path.join(outdir, name))
                if status == "Complete" or k == "ZIP":
                    last_end[k] = end
                emit("file", [name, k, off, end - off, digest, status])
            pos += len(data)
            tail = buf[-overlap:]
            speed = pos / MB / max(time.time() - began, 0.001)
            emit("progress", (pos / size, speed, count))


def write_csv(path, source, digest, rows):
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerows([["Source", source], ["Source SHA-256", digest],
                     ["Generated", datetime.now().isoformat(timespec="seconds")],
                     [], FIELDS])
        w.writerows(rows)


class App(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("CarveGUI - Forensic File Carving Tool")
        self.geometry("900x620")
        self.resizable(True, True)
        self.update_idletasks()
        window_width, window_height = 900, 620
        screen_width = self.winfo_screenwidth()
        screen_height = self.winfo_screenheight()
        x = (screen_width - window_width) // 2
        y = (screen_height - window_height) // 2
        self.geometry(f"{window_width}x{window_height}+{x}+{y}")
        self.q, self.stop = queue.Queue(), threading.Event()
        self.source = self.digest = None
        self.rows, self.busy = [], False
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(5, weight=1)

        self.hash_label = ctk.CTkLabel(self, text="Source SHA-256: load a file")
        self.hash_label.grid(row=0, column=0, sticky="w", padx=15, pady=8)

        cfg = ctk.CTkFrame(self)
        cfg.grid(row=1, column=0, sticky="ew", padx=15)
        cfg.grid_columnconfigure(1, weight=1)
        self.src_entry = self.path_row(cfg, 0, "Source image", self.pick_source)
        self.out_entry = self.path_row(cfg, 1, "Output folder", self.pick_output)
        boxes = ctk.CTkFrame(cfg, fg_color="transparent")
        boxes.grid(row=2, column=0, columnspan=3, sticky="w", padx=8, pady=6)
        self.checks = {}
        for k in SIGS:
            self.checks[k] = ctk.BooleanVar(value=k != "GIF")
            ctk.CTkCheckBox(boxes, text=k, variable=self.checks[k],
                            width=80).pack(side="left")

        bar = ctk.CTkFrame(self, fg_color="transparent")
        bar.grid(row=2, column=0, sticky="w", padx=15, pady=8)
        self.start_btn = self.button(bar, "▶ Start carving", self.start)
        self.button(bar, "⏹ Stop", self.stop.set)
        self.button(bar, "Export report (CSV)", self.export)
        self.button(bar, "About", lambda: messagebox.showinfo(
            "About", "CarveGUI 1.0\nRead-only signature-based file carver."))

        self.progress = ctk.CTkProgressBar(self)
        self.progress.set(0)
        self.progress.grid(row=3, column=0, sticky="ew", padx=15)
        self.status = ctk.CTkLabel(self, text="Ready")
        self.status.grid(row=4, column=0, sticky="w", padx=15)

        panes = ctk.CTkFrame(self, fg_color="transparent")
        panes.grid(row=5, column=0, sticky="nsew", padx=15, pady=10)
        panes.grid_columnconfigure((0, 1), weight=1, uniform="p")
        panes.grid_rowconfigure(0, weight=1)
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background="white", foreground="black",
                        fieldbackground="white")
        cols = ("Name", "Type", "Size", "Offset", "Status")
        self.table = ttk.Treeview(panes, columns=cols, show="headings")
        for c in cols:
            self.table.heading(c, text=c)
            self.table.column(c, width=80)
        self.table.grid(row=0, column=0, sticky="nsew", padx=(0, 8))
        self.logbox = ctk.CTkTextbox(panes, state="disabled")
        self.logbox.grid(row=0, column=1, sticky="nsew")
        self.after(100, self.poll)

    def path_row(self, parent, row, text, cmd):
        ctk.CTkLabel(parent, text=text).grid(row=row, column=0, padx=8, pady=4)
        entry = ctk.CTkEntry(parent, state="readonly")
        entry.grid(row=row, column=1, sticky="ew")
        ctk.CTkButton(parent, text="Browse", width=80, command=cmd).grid(
            row=row, column=2, padx=8)
        return entry

    def button(self, parent, text, cmd):
        b = ctk.CTkButton(parent, text=text, command=cmd)
        b.pack(side="left", padx=(0, 8))
        return b

    def set_entry(self, entry, value):
        entry.configure(state="normal")
        entry.delete(0, "end")
        entry.insert(0, value)
        entry.configure(state="readonly")

    def log(self, msg):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", f"[{datetime.now():%H:%M:%S}] {msg}\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def emit(self, kind, value=None):
        self.q.put((kind, value))

    def run_thread(self, work):
        self.busy = True
        self.stop.clear()
        self.start_btn.configure(state="disabled")

        def wrapper():
            try:
                work()
            except Exception as e:
                self.emit("log", f"ERROR: {e}")
            self.emit("done")

        threading.Thread(target=wrapper, daemon=True).start()

    def pick_source(self):
        path = "" if self.busy else filedialog.askopenfilename()
        if not path:
            return
        self.source, self.digest = path, None
        self.set_entry(self.src_entry, path)
        self.hash_label.configure(text="Source SHA-256: calculating...")

        def work():
            self.emit("hash", sha256_file(path, self.stop))

        self.run_thread(work)

    def pick_output(self):
        path = "" if self.busy else filedialog.askdirectory()
        if path:
            self.set_entry(self.out_entry, path)

    def start(self):
        out = self.out_entry.get()
        kinds = [k for k, v in self.checks.items() if v.get()]
        if not (self.digest and out and kinds):
            messagebox.showwarning("CarveGUI", "Load a source (wait for its hash), "
                                   "choose an output folder and a file type.")
            return
        if os.stat(out).st_dev == os.stat(self.source).st_dev and not \
                messagebox.askyesno("Same drive", "Output is on the source's "
                                    "drive. Continue only if the source is a "
                                    "working copy. Continue?"):
            return
        # a new folder per run, so earlier results are never touched
        outdir = os.path.join(out, f"carve_{datetime.now():%Y%m%d_%H%M%S_%f}")
        os.makedirs(outdir)
        self.rows = []
        self.table.delete(*self.table.get_children())
        self.progress.set(0)
        source, digest = self.source, self.digest

        def work():
            rows = []

            def emit(kind, value):
                if kind == "file":
                    rows.append(value)
                self.emit(kind, value)

            self.emit("log", f"Scanning to {outdir}")
            carve(source, outdir, kinds, self.stop, emit)
            stopped = self.stop.is_set()
            write_csv(os.path.join(outdir, "report.csv"), source, digest, rows)
            self.emit("log", "Scan stopped." if stopped else "Scan complete.")
            if not stopped:
                same = sha256_file(source, self.stop) == digest
                self.emit("log", "Source hash verified unchanged." if same
                          else "Source hash NOT verified.")

        self.run_thread(work)

    def poll(self):
        for _ in range(200):
            if self.q.empty():
                break
            kind, v = self.q.get()
            if kind == "log":
                self.log(v)
            elif kind == "hash" and v:
                self.digest = v
                self.hash_label.configure(text=f"Source SHA-256: {v}")
                self.log("Source loaded and hashed.")
            elif kind == "file":
                self.rows.append(v)
                self.table.insert("", "end", values=(v[0], v[1], v[3], v[2], v[5]))
            elif kind == "progress":
                self.progress.set(v[0])
                self.status.configure(
                    text=f"{v[0]:.0%} | {v[1]:.0f} MB/s | Found: {v[2]}")
            elif kind == "done":
                self.busy = False
                self.start_btn.configure(state="normal")
        self.after(100, self.poll)

    def export(self):
        if self.busy or not self.rows:
            messagebox.showinfo("CarveGUI", "No finished results to export.")
            return
        path = filedialog.asksaveasfilename(defaultextension=".csv")
        if path and os.path.exists(path) and os.path.samefile(path, self.source):
            messagebox.showerror("CarveGUI", "Cannot overwrite the source.")
        elif path:
            write_csv(path, self.source, self.digest, self.rows)


if __name__ == "__main__":
    ctk.set_appearance_mode("light")
    App().mainloop()
