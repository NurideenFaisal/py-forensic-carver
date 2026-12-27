# py-forensic-carver
Design and implementation of a digital forensic tool: validated file carving, gap-based fragment recovery, FAT32 deleted-file recovery, and LLM/agent log forensics. Course project, Python + CustomTkinter GUI.

## What this is

A read-only digital forensics tool for recovering and verifying data from disk
images and for auditing what an AI agent actually did. Unlike classic signature
carvers (Foremost, Scalpel), every recovered file is **validated** and labelled
with the strength of the check that passed — so an investigator never treats a
weak hit as proven evidence.

**Core features**
- 🔐 **Evidence integrity** — SHA-256 of the source (1 MiB chunks), re-checked after each run; source opened read-only; outputs never overwritten.
- 🪚 **Validated carving** — JPEG, PNG, BMP, PDF, ZIP with format-specific validators (PNG/ZIP CRC, JPEG decode, ZIP EOCD position check).
- 🧩 **Bi-fragment gap carving** — recovers PNG/ZIP split by whole 512-byte clusters (capped at 256 KiB for performance).
- 🗂️ **FAT32 undelete** — parses the boot sector and FAT to recover `0xE5` deleted entries.
- 🤖 **Agent log forensics** — judges an agent's deletion claim as **Supported / Refuted / Insufficient** by cross-referencing tool traces with DB audit records.
- 📊 **CSV report** — name, type, offset, size, SHA-256, and validation status per file.
- 🖥️ **GUI** — threaded CustomTkinter interface with progress, results table, event log, and a Stop button.

> Built as a final report project for *Advanced Digital Forensics*. See the
> report PDF for the full design rationale and test results.
