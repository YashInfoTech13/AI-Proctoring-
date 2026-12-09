# Exam DivyaDrishti — AI exam proctoring for every college

**Live demo:** https://proctorx-demo.onrender.com (first visit after a quiet spell takes about a minute to wake) · **Website & tour:** https://yashinfotech13.github.io/AI-Proctoring-/ · **Powered by [Yash Infotech Pvt. Ltd.](https://yashinfotech13.github.io/Dashboard/)**, Pune · WhatsApp 90223 58855

Exam DivyaDrishti is proprietary software. This repository holds the public website and an **encrypted** release.
The source code is not published, and **nothing can be unpacked or installed without the install password** issued by Yash Infotech.
To get a licence and an install password for your college, contact us on WhatsApp at 90223 58855.

## What's here
| Path | What it is |
|---|---|
| `dist/proctorx.pxpkg` | Exam DivyaDrishti, encrypted (AES-256-GCM, key from the password via scrypt) |
| `dist/SHA256SUMS` | checksum of the package |
| `install.js` | installer: asks for the password, verifies the package's integrity, then unpacks |
| `deploy/server-setup.sh` | one-command install on your own Ubuntu server; asks for the password before installing anything |
| `render.yaml`, `Dockerfile.render` | free public demo on Render, built from the encrypted package |
| `docs/` | the website |

## Install
**Your own server (real exams)** — Ubuntu on Oracle Cloud Always Free or any VPS, x86 or ARM:
```bash
curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh -o px-setup.sh
sudo bash px-setup.sh            # asks for the install password first
```
You get HTTPS, the exam server, a sandboxed code runner with no internet access, and daily backups.
Add `DOMAIN=exams.yourcollege.edu` before `bash` to use your own domain.

**Free demo with saved data: Render + Neon (₹0)**
1. [neon.tech](https://neon.tech): create a project in **AWS Asia Pacific (Singapore)**, then *Connect* → copy the connection string.
2. [Deploy to Render](https://render.com/deploy?repo=https://github.com/YashInfoTech13/AI-Proctoring-): paste it as `DATABASE_URL`, and the install password as `PX_PASSWORD`.
3. Open the `onrender.com` address and sign in as `owner / Owner@12345` (no college code).

Every change is copied to Neon within a second. When the free Render service wakes from sleep, it restores everything from Neon.

**Any machine with Node.js 22.5+:** `node install.js --out ./proctorx`, then follow `proctorx/README.md`.

## Mulyankan · offline paper checking (7.2)

A second module for written exams on paper. Each college opens it at `/<college-code>/evaluate` (for example `/sit/evaluate`); the product website has an **Online exams / Offline paper checking** switch at the top.

- Upload scanned answer booklets in bulk (PDF or JPG/PNG): one file per student, photos named by roll number, or one batch PDF split every N pages.
- The reader transcribes handwriting and maps answers to question numbers; the examiner's rules turn the match with the model answer and key points into marks (sliding scale, bands or all-or-nothing, with a live preview).
- "Attempt any N" sections, blank-page strike-through, a "seen" mark on every page, duplicate-scan detection, review and moderation, approval, publishing.
- Outputs: marksheet (Excel and PDF) and checked copies of each booklet (PDF, or all as a ZIP).
- Scans are encrypted at rest (AES-256-GCM) and deleted after the retention period.

To read real handwriting, set `ANTHROPIC_API_KEY` on the server (optionally `EVAL_MODEL`). Without it, examiners type the answers and the engine still scores them; demo mode reads the bundled sample booklets.

### 7.3 · security and quality for paper checking

- **Blind checking**: examiners see booklet codes (MLY-XXX-XXX) instead of roll numbers or names, and the cover's top part is hidden; only the admin can match codes.
- **Sheet distribution**: booklets are shuffled and shared evenly; each examiner sees only their own. **Edit lock**: one examiner at a time per booklet.
- **Double check and moderation**: a set share of booklets, plus every one near the pass mark, goes to a second examiner who can't see the first marks; a large gap sends it to the moderator.
- **Tamper-proof ledger**: hash-chained record of every upload, change, approval and download, plus an integrity check that also re-verifies every stored page.
- **Traceable downloads**: each PDF or Excel file is watermarked with who downloaded it, when, from where, and a reference recorded in the ledger.
- **Copying detection** (unusual shared wording, not the model answer), duplicate scans and missing pages.
- **Insights**: question difficulty and discrimination, CO attainment levels (NBA/NAAC), examiner monitoring (rushed approvals, lenient or strict marking).
- **Re-evaluation** by a different examiner, kept blind, with a minimum-change rule; **public marksheet verification** by a 12-character code.
