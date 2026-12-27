"""Run: python main.py"""
import os
from tkinter import filedialog, messagebox
import gui_base as g
from core import carving, fat32, agentlog

g.SIGS = {k: ([v[0]], k.lower(), 0) for k, v in carving.TYPES.items()}
g.carve = carving.carve

class App(g.App):
    def __init__(self):
        super().__init__()
        bar = g.ctk.CTkFrame(self, fg_color="transparent"); bar.grid(row=6, column=0, sticky="w", padx=15, pady=6)
        self.button(bar, "Recover deleted (FAT32)", self.fat)
        self.button(bar, "Analyse agent log", self.agent)

    def fat(self):
        src, out = self.source, self.out_entry.get()
        if self.busy or not (src and out): return messagebox.showwarning("FAT32", "Load a source and output folder.")
        def work():
            d = os.path.join(out, f"fat32_{g.datetime.now():%Y%m%d_%H%M%S_%f}"); os.makedirs(d)
            found = fat32.recover(src, d)
            for r in found: self.emit("log", f"{r}")
            self.emit("log", f"{len(found)} deleted file(s) recovered")
        self.run_thread(work)

    def agent(self):
        p = filedialog.askopenfilename(filetypes=[("JSON", "*.json")])
        if not p: return
        try:
            for line in agentlog.evaluate(p)[1]: self.log(line)
        except Exception as e: messagebox.showerror("Agent log", str(e))

g.ctk.set_appearance_mode("light")
App().mainloop()
