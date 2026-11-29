# ProctorX — AI exam proctoring for every college

**Website & tour:** https://yashinfotech13.github.io/AI-Proctoring-/ · **Powered by [Yash Infotech Pvt. Ltd.](https://yashinfotech13.github.io/Dashboard/)**, Pune · WhatsApp 90223 58855

ProctorX is proprietary software. This repository holds the public website and an **encrypted** release.
The source code is not published, and **nothing can be unpacked or installed without the install password** issued by Yash Infotech.
To get a licence and an install password for your college, contact us on WhatsApp at 90223 58855.

## What's here
| Path | What it is |
|---|---|
| `dist/proctorx.pxpkg` | ProctorX, encrypted (AES-256-GCM, key from the password via scrypt) |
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

**Free public demo** — [Deploy to Render](https://render.com/deploy?repo=https://github.com/YashInfoTech13/AI-Proctoring-), enter the install password as `PX_PASSWORD`. It sleeps when idle and resets itself.

**Any machine with Node.js 22.5+:** `node install.js --out ./proctorx`, then follow `proctorx/README.md`.
