# ProctorX — AI exam proctoring for every college

[![Tests](https://github.com/YashInfoTech13/AI-Proctoring-/actions/workflows/ci.yml/badge.svg)](https://github.com/YashInfoTech13/AI-Proctoring-/actions/workflows/ci.yml)
[![Website](https://github.com/YashInfoTech13/AI-Proctoring-/actions/workflows/pages.yml/badge.svg)](https://yashinfotech13.github.io/AI-Proctoring-/)

**Website & live tour:** https://yashinfotech13.github.io/AI-Proctoring-/ · **Powered by [Yash Infotech Pvt. Ltd.](https://yashinfotech13.github.io/Dashboard/)**, Pune · WhatsApp 90223 58855

| Deploy option | Cost | How |
|---|---|---|
| **Free public demo** | ₹0 | [Deploy to Render](https://render.com/deploy?repo=https://github.com/YashInfoTech13/AI-Proctoring-) — uses `render.yaml` (free plan, demo data, resets itself) |
| **Your own server** (recommended for real exams) | ₹0 on Oracle Cloud Always Free, or any paid VPS | `curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh \| sudo bash` |
| Managed cloud, persistent | paid | Render with `deploy/render.production.yaml` (persistent disk) |
| Ready-made images | — | `ghcr.io/yashinfotech13/proctorx`, `proctorx-runner`, `proctorx-allinone`, `proctorx-demo` |
| Try locally | — | `npm run demo` → http://localhost:8080 |

See **[Hosting guide](#hosting-free-now-upgrade-later)** below.

---

Schedule exams, invigilate every candidate live, grade and analyse results, all from one admin desk. Every rule that matters runs **on the server**: answer keys, marking, the clock, tab-switch limits, device locks and the audit trail. A student who edits the page in their browser cannot change any of them.

- **Zero npm dependencies.** Node.js 22.5 or newer, nothing to install. It uses Node's built-in SQLite and crypto.
- **One process, one data folder.** Back up `data/` and you have everything.

---

## Try it in 1 minute (demo mode)

```bash
npm run demo              # or: DEMO_MODE=1 node --no-warnings server.js
# open http://localhost:8080
```

Demo mode creates sample accounts and two years of results. It also shows each 2FA code on screen, so you can try it without a phone.

| Role | College code | Username | Password |
|---|---|---|---|
| Platform administrator (all colleges) | *(leave blank)* | `owner` | `Owner@12345` |
| College admin | `SIT` | `admin` | `Admin@12345` |
| Examiner | `SIT` | `prof.rao` | `Exam@12345` |
| Student (year 3) | `SIT` | `s301` … `s312` | `Student@123` |
| Second college admin | `GCE` | `admin` | `Admin@12345` |
| Second college student | `GCE` | `g201` … `g206` | `Student@123` |

The two demo colleges are completely separate: the same username `admin` is two different accounts. Open `http://localhost:8080/?college=SIT` to see a branded sign-in page.

Try these:
- **Database Systems — Quiz 3** is open for year-3 students and works on phones and tablets too.
- **Programming Lab — Mixed Paper** has all seven question types, including a Python and a C programming question you can run.
- **Proctored Quiz 4** is the high-security setup: access code `DBMS-4421`, entire-screen sharing (computers only), a room scan at check-in, and a waiting room where the proctor admits each student.
- **Database Systems — Unit Test (random paper for every student)** draws 6 MCQs and 1 written answer from the CS301 question bank, so each student gets a different paper.
- To watch a live sitting, use two different browsers, for example Chrome for the admin and Edge or a private window for the student.

> Never run demo mode on a real server.

---

## Hosting: free now, upgrade later

### A. Free public demo on Render (5 minutes, no server to manage)
1. Sign in at [render.com](https://render.com) with GitHub.
2. Open **https://render.com/deploy?repo=https://github.com/YashInfoTech13/AI-Proctoring-** → **Apply**.
3. You get `https://proctorx-demo.onrender.com` (or similar). Sign in as `owner / Owner@12345` (no college code) or `SIT · admin / Admin@12345`.

Limits of the free plan: 512 MB RAM and a small CPU share. It sleeps after 15 minutes without visitors and takes about a minute to wake. Nothing is saved between restarts, so the demo resets itself; that is fine for showing it, but not for real exams. Programming questions support Python, C, C++ and JavaScript here, and programs that try to use the network are refused.

### B. Your own secure server, free on Oracle Cloud (real exams)
1. Create an Oracle Cloud account (needs a card for verification; Always Free resources are not charged). Pick a home region close to your students (Mumbai or Hyderabad).
2. **Compute → Instances → Create**: image *Canonical Ubuntu 24.04*, shape *VM.Standard.A1.Flex* (Ampere ARM) with 2 OCPU / 12 GB, which is within the current Always Free limit. Add your SSH key.
3. **Networking → your VCN → Security list → Add ingress rules**: TCP 80 and 443 (and UDP 443) from `0.0.0.0/0`.
4. SSH in and run:
   ```bash
   curl -fsSL https://raw.githubusercontent.com/YashInfoTech13/AI-Proctoring-/main/deploy/server-setup.sh | sudo bash
   ```
   It installs Docker, opens the firewall, generates strong secrets, and starts HTTPS + the exam server + the sandboxed code runner. It prints your address (e.g. `https://129-154-1-2.sslip.io`) and the platform administrator password. It also sets a daily database backup.
5. Later, with your own domain: point an A record at the server and run `sudo DOMAIN=exams.yourcollege.edu bash /opt/proctorx/deploy/server-setup.sh` after setting `DOMAIN=` in `/opt/proctorx/.env`.

**Upgrading later** — nothing changes in the app:
- *Bigger server:* resize the Oracle VM, or move to a paid VPS (Oracle pay-as-you-go, AWS Lightsail, DigitalOcean, Hetzner, an on-premise college server). Run the same script there, copy `/opt/proctorx/.env` and the latest backup across, and point the domain at the new IP.
- *Updates:* `sudo bash /opt/proctorx/deploy/server-setup.sh` pulls the newest version and keeps data and secrets.
- *Backups:* `/opt/proctorx/backups` (14 days). Also keep a copy of `/opt/proctorx/.env` safe — `APP_SECRET` is needed to read the data.

## Deploy to production

The camera and microphone only work over **HTTPS**, so always put the app behind a proxy that provides HTTPS.

### Option A — Docker + Caddy (automatic HTTPS)

```bash
cp .env.example .env        # set DOMAIN, APP_SECRET, SUPER_ADMIN_PASSWORD and RUNNER_TOKEN
docker compose up -d
```

Caddy gets and renews the certificate itself. Point your domain's DNS at the server first. In this setup the app container is read-only, runs as a non-root user with all capabilities dropped, and is only reachable through Caddy.

### Option B — plain Node + nginx + systemd

```bash
sudo useradd --system proctorx
sudo mkdir -p /opt/proctorx && sudo cp -r . /opt/proctorx
sudo cp .env.example /opt/proctorx/.env      # fill it in
sudo cp deploy/proctorx.service /etc/systemd/system/
sudo systemctl enable --now proctorx
# then add deploy/nginx.conf and run certbot
```

### First sign-in

The **platform administrator** is created from `SUPER_ADMIN_USERNAME` / `SUPER_ADMIN_PASSWORD`. If you leave the password empty, a random one is printed in the log. They sign in with the college code left blank and then add colleges, each with its first admin. (Set `ADMIN_PASSWORD` too to create one college and its admin straight away.) At first sign-in every account must:
1. Set up an authenticator app (Google Authenticator, Microsoft Authenticator or Authy).
2. Choose a new password.

New accounts you create work the same way: you give each person a temporary password, and they enrol 2FA and replace the password the first time they sign in.

### Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `APP_SECRET` | generated into `data/secret.key` | Encrypts 2FA keys and signs certificates and the audit chain. **Back it up.** |
| `SUPER_ADMIN_USERNAME` / `SUPER_ADMIN_PASSWORD` / `SUPER_ADMIN_NAME` | `owner` / random | Platform administrator (created once) |
| `COLLEGE_CODE` / `COLLEGE_NAME` + `ADMIN_USERNAME` / `ADMIN_PASSWORD` | — | Optional first college and its admin, created when there are no colleges yet |
| `DEFAULT_COLLEGE_CODE` | `MAIN` | College that existing data moves into when upgrading a single-college database |
| `DOMAIN` | — | Your public hostname (used by Caddy) |
| `ORG_NAME` | `ProctorX` | Name shown in the app and in authenticator apps |
| `PORT` / `HOST` | `8080` / `0.0.0.0` | Listen address |
| `DATA_DIR` | `./data` | Database, evidence photos and secret key |
| `TRUST_PROXY` | `0` | Set to `1` behind Caddy/nginx so real client IPs are used |
| `COOKIE_SECURE` | `1` | Keep at `1` in production (HTTPS-only cookie) |
| `SESSION_IDLE_MIN` / `SESSION_MAX_HOURS` | `30` / `12` | Session idle timeout and maximum session length |
| `LOGIN_LIMIT_PER_IP` | `300` | Sign-ins per minute from one address (exam halls share one) |
| `RUNNER_URL` / `RUNNER_TOKEN` | — | Where the code runner lives and its shared secret. Set by docker-compose. |
| `DEMO_MODE` | `0` | Sample data and on-screen 2FA codes. **Never in production.** |

### Backups

```bash
npm run backup                 # consistent snapshot into ./backups, safe while running
```

Also keep a copy of `data/secret.key` (or your `APP_SECRET`) somewhere safe. Without it, 2FA keys can't be read and certificates can't be verified.

---

## Many colleges on one installation

ProctorX runs any number of colleges. Each college has its own accounts, exams, question bank, alerts, audit trail and results.

**The platform administrator** (`SUPER_ADMIN_*` in `.env`) signs in without a college code and sees the **Colleges** console:
- **Add college** asks for everything up front:
  - name, short name, college code, type, affiliation, year of establishment, accreditation, AISHE ID and principal;
  - full address;
  - website, official email and phone;
  - contact person with designation, mobile and email;
  - logo (PNG/JPG, resized in the browser), brand colour, tagline and departments;
  - student limit and status;
  - the first college admin (with a generated temporary password).
- **Manage** opens a college with full admin rights, under a banner showing which college you are in. Anything can be fixed or updated there: accounts, exams, permissions, question bank and results. **← All colleges** returns to the console.
- **Edit details** updates the profile. Suspending a college (step-up code required) signs everyone in it out and blocks sign-in until it is reactivated.
- **Copy sign-in link** gives a branded link such as `https://exams.example.edu/?college=SIT`. It shows the college logo and fills in the code.

**College admins** have every admin right inside their own college: accounts, examiner permissions, exams, question bank and analytics. They can update their college profile (contact details, logo, departments). Only the platform administrator can change the college code, name, plan or status.

Sign-in needs **college code + username + password + authenticator code**. Usernames only have to be unique inside a college.

Upgrading from a single-college install moves every account and exam into a college `MAIN` (`DEFAULT_COLLEGE_CODE` to change it). It also creates the platform administrator on first start.

## Question bank: Bloom's taxonomy and CO-PO mapping

**Question bank** (admins, and examiners with the *Manage the question bank* permission):
1. **Add a subject** with its course outcomes (CO1…CO6), the CO-PO/PSO matrix (strength 1–3) and an attainment target per CO.
2. **Download the template** (Excel, Word or CSV). It carries the college logo, name, address, website, email and phone, the subject details, and an instructions sheet.
   - The Excel template has dropdowns for Type, Bloom's level, CO, Difficulty and Language, plus a CO-PO matrix sheet.
   - The Word template uses a simple text format (`Q1. [MCQ] …`, `A) …`, `Answer: B`, `Marks: 2 | Bloom: L2 | CO: CO1 | PO: PO1, PO2 | Difficulty: Easy | Unit: 3`).
3. **Upload** the filled Excel, Word or PDF (a Word file saved as PDF works; scanned PDFs are refused with a clear message).
   - A preview lists every question read. It also shows each row with a problem and the reason, for example "Correct answer "Z" does not match any option" or "Bloom's level "L9" not recognised".
   - Duplicates already in the bank are flagged. You choose what to import.
   - The parser accepts reordered or renamed columns, `L2` / `2` / `Understand`, `CO1` / `1`, and `PO1, PO2` / `1,2`.
4. Filter by type, Bloom's level, CO, difficulty and unit. Edit or add single questions. **Export to Excel** (needs the download permission) produces a file that can be uploaded again.

**Random paper for every student.** In the paper builder, add **bank rules**, for example *"draw 6 MCQs from CS301, Bloom L1–L2, Unit 2"* and *"1 written answer for CO3, 10 marks"*.
- Every student gets a different random set, still grouped by section.
- Question and option order is shuffled per student. Shuffle is on by default.
- The builder shows live how many bank questions match each rule and the variety. **Preview two students** shows two sample papers and their overlap.
- An exam is refused if a rule asks for more questions than the bank holds.
- Fixed questions and bank rules can be mixed in one paper.

**Outcome attainment (OBE).** Analytics shows:
- per subject and CO: the average score, the % of students reaching the CO target, and the attainment level (3 / 2 / 1);
- PO attainment computed from the CO-PO matrix;
- performance by Bloom's level.

Questions written in the builder can be tagged with Bloom, CO, PO, difficulty and unit too.

## Question papers: objective, subjective and programming — in any mix

When setting a paper, the admin can add any combination of seven question types. Optional sections (Part A, Part B, …) keep them grouped; questions are shuffled inside each section. One-click templates start an **objective**, **subjective**, **programming** or **mixed** paper.

| Type | How it is marked |
|---|---|
| Multiple choice (one answer) | Exact. Negative marking optional. |
| Multiple select | Partial marks for each correct option chosen; any wrong option scores as wrong. |
| True / False | Exact |
| Numeric | Exact, within the ± tolerance you set (units shown) |
| Fill in the blank | Any of the accepted answers (case-sensitive optional) |
| Written answer | **Matched against the model answer you write.** Set the match for full marks when scheduling (default **80%**). Below it: proportional marks or zero — your choice. |
| Programming | **Student writes and runs code in the built-in editor.** Python, JavaScript, C, C++ and Java. Marked by test cases — set the % of tests that earns full marks (default **80%**). |

**How written answers are matched:** the answer is compared with the model answer by key-idea coverage (55%), overall wording (30%) and phrasing (15%), with optional key terms weighed in. Very short answers are scaled down. In testing, a good paraphrase scored 87%, a decent one-liner 45%, vague or off-topic answers 0%. The examiner sees the match % against your threshold and can change any mark.

**Programming questions:**
- You write the task, starter code, an optional model solution and test cases (input → expected output). **Fill outputs from model** and **Check model** run your solution to fill in and verify expected outputs.
- Mark tests **hidden** — they never reach the student's browser and only run after submission.
- Students get a code editor (line numbers, Tab, auto-indent) with **▶ Run** against the sample tests or their own custom input; compile errors and output are shown. Runs are limited to one every 2.5 s and 200 per exam. Pasting is blocked.
- After submission every test runs (including hidden ones); marks appear in seconds. Examiners see each test's result and can re-run or adjust.

### How student code is kept safe
Student programs never run inside the exam server. In production they run in a separate `runner` container (`Dockerfile.runner`) that has:
- no internet (an internal-only Docker network) and, inside, no network namespace per run;
- a read-only filesystem, non-root user, all capabilities dropped, at most 256 processes, 1 GB RAM, 2 CPUs;
- per run: a fresh temp folder, wall-clock time limit, CPU/memory/process/file-size/open-file limits, a clean environment, 64 KB output cap;
- a shared secret (`RUNNER_TOKEN`) — it refuses every other caller.

`npm run test:runner` attacks it with infinite loops, memory bombs, fork bombs, endless output, network access and giant files — all are contained. Without `RUNNER_URL` the runner is embedded in the server, which is fine for demos but not for real exams.

## Before every exam: check → practice → instructions → start

Students go through a four-step guided screen before the real paper opens:

1. **Devices.**
   - **Automatic checks:**
     - browser,
     - connection delay and upload speed,
     - camera permission and resolution,
     - face position and lighting (with an on-screen oval guide),
     - single display,
     - full-screen support,
     - battery,
     - entire-screen sharing when the exam needs it.
   - **Hands-on checks:**
     - a **voice test**: say "I am ready" and the app listens,
     - a **speaker test**: count the beeps.
   - A readiness ring fills as checks pass. Required checks must pass before the student can continue.
2. **Practice round.** 2–5 random general questions (sums, percentages, simple equations, number patterns), the same kind for everyone. The camera runs as it will in the real exam. Students can leave the window once to see exactly what a tab-switch warning looks like, at no cost. The server marks the round and shows a review.
3. **Instructions.**
   - **What the student sees:** the key facts (questions, minutes, pass mark, negative marking) and one card per rule for this exam.
   - **What they must do:** tick three confirmations, and wait through a short 10-second reading timer.
4. **Start.** Check-in photo, an optional room scan and waiting room, then the exam.

The server **refuses to open the real exam** until the student has completed a practice round in the last 3 hours. This is on by default and can be switched off per exam. The readiness report (score, each check, connection speed, practice result, device) is saved with the attempt. Proctors see "ready 96%" on the live wall and the full report in the review.

## What the admin controls

- **Access control page.** A permission grid that decides what examiners may do. You set defaults for all examiners, plus personal exceptions for each one. Every rule is enforced by the server.

  | Permission | Default for examiners |
  |---|---|
  | Live monitor | on |
  | Watch a student's live window | on |
  | Message | on |
  | Add time | on |
  | Admit / refuse in the lobby | on |
  | Ask for a room scan | on |
  | **End a student's exam** | off |
  | Review & grade | on |
  | See evidence | on |
  | Analytics | on |
  | Collusion scan | on |
  | **Schedule exams** | off |
  | **Download** | off |

- **Downloads are admin-only by default.** Results spreadsheets and evidence reports can only be downloaded with the download permission. Any blocked attempt triggers an instant alert to every signed-in admin, recorded in the alert centre (bell icon) and the audit log. Students and examiners who press Ctrl+S, Ctrl+P, Print Screen or try to save images are blocked and reported the same way. Printing shows a blank "Printing is disabled" page.
- **Per-exam rules, set when scheduling:**
  - **Tab switches allowed.** The default is **0**: the first switch closes the exam.
  - **Camera warnings allowed** (default 3). Camera off, covered, frozen, face missing or another person each count as one warning. Past the limit the exam closes automatically, or is flagged, as you choose.
  - Entire-screen sharing.
  - Room scan at check-in.
  - Waiting room (lobby).
  - Access code.
  - Allowed exam-centre networks.
  - Question pool.
  - Co-proctors.

## Proctoring tools

- **Live window.** Click **Watch** on any student. You see their camera and entire screen updating every second, plus the question they are on and their current answer. Message them, add time, ask for a room scan or end their exam from the same window. The ending option only appears for people with the end-exam permission.
- **Room scan.** Click **Scan room** on any student, in the waiting room or during the exam. They get a guided 30-second scan: desk, left, behind, right, under the desk, ears and hands. Phones and tablets can switch to the back camera. The frames play back as a flipbook in the **Room scans** tab. The time the scan takes is added back to the student's clock. A scan not done within 2½ minutes is flagged.
- **Ask proctor.** Students can raise a hand. It appears on the live wall and as an alert.
- **Anti-screenshot veil.** The question blurs the moment the exam window loses focus.

## Phones and tablets

- **Phones:** a top bar and a bottom tab bar, with pop-up sheets for the rest of the menu.
- **Tablets:** a slim icon menu down the side.
- **Exam room on a phone:** the camera floats as a small picture-in-picture, the question list opens from the bottom, and Previous / Questions / Next sit within thumb reach.
- Screen sharing is not possible on phones and tablets. For exams that require it, students are told to use a computer.

## Security model

### Accounts and sessions

| Control | How |
|---|---|
| Passwords | scrypt with a unique salt. At least 10 characters, with letters and a number. |
| Two-factor | RFC 6238 TOTP, required for every account. Keys are encrypted at rest with AES-256-GCM. Each code works only once. |
| Brute force | Accounts lock after 5 failures, for 15 minutes rising to 2 hours. There are rate limits per account and per network. |
| Sessions | Random 256-bit token in an HttpOnly, Secure, SameSite=Strict `__Host-` cookie. The server stores only a hash of it. Idle and absolute timeouts apply. |
| Stolen cookies | Each session is bound to the browser it was created in. A cookie replayed from another browser ends the session. |
| CSRF | A per-session token is required on every change, and the request Origin is checked. |
| Sensitive actions | Deleting exams, resetting 2FA and opening another account all ask for a fresh authenticator code (step-up). |
| Admin "open account" | Read-only and fully audited. |
| One student, one session | A new student sign-in closes older sessions. It is refused while their exam is live on another device. |
| Browser hardening | Strict Content-Security-Policy (no inline script), HSTS, frame blocking, no-referrer and Permissions-Policy. |

### Exam integrity

| Threat | Defence |
|---|---|
| Reading answers from the page | The browser never receives answer keys or marking keywords. Marking happens only on the server. |
| Changing the timer | The deadline is held by the server. Late answers are refused, and a sweeper closes expired attempts even if the browser is gone. |
| Hiding tab switches | Each switch is counted on the server. The limit and the auto-submit are enforced there. |
| Getting the paper early | Questions are released only after check-in, inside the start window. |
| Sharing the paper | Questions and options are shuffled per candidate. A pool can be set so each candidate draws N of M questions. A name watermark covers the screen. |
| Someone else sitting the exam | Check-in photo, an optional lobby where a proctor compares the photo with the live camera before admitting, and periodic snapshots. |
| Sitting from home / outside the hall | Optional access code announced in the hall, plus optional IP / network allow-list per exam. |
| Second device or account sharing | The attempt is locked to one session. Second sign-ins are blocked and flagged. Device fingerprint and IP changes are logged. |
| Killing the camera or network | A missing heartbeat for 45 seconds is flagged. A stopped camera blocks the screen and is reported. |
| Answer copying | The collusion scan compares every pair of candidates: identical *wrong* MCQ answers, copied wording in written answers, and near-identical submit times. |
| Too-perfect speed | Answer-speed anomaly flag: very fast answers with very high accuracy. |
| Editing results afterwards | Each result carries an HMAC-signed certificate that anyone can check at `/#verify`. |
| Editing the logs | The audit log is an HMAC hash chain. **Audit log → Verify** shows the first altered entry. |
| Tampered evidence | Every snapshot is stored with its SHA-256 hash. |
| CSV formula injection | Cells starting with `=`, `+`, `-`, `@` are neutralised on export. |

### What a browser cannot stop

No browser-based proctoring can stop a second phone held out of view, or a helper hidden behind the camera. For high-stakes exams, combine:
- the **lobby**,
- an **access code** read out in the hall,
- an **IP allow-list** for the exam centre,
- **camera and microphone**,
- **auto-submit** on the tab limit,

and keep a human proctor watching the live wall. Face checks use the browser's FaceDetector where available, and otherwise a skin-region heuristic calibrated at check-in. Treat them as alerts for a human to judge, not as proof.

---

## Tests

```bash
DEMO_MODE=1 DATA_DIR=/tmp/pxtest PORT=8099 node --no-warnings server.js &
BASE=http://localhost:8099 npm test
# multi-college + question bank (fresh demo server):
DEMO_MODE=1 DATA_DIR=/tmp/pxc PORT=8098 node --no-warnings server.js &
BASE=http://localhost:8098 npm run test:colleges
```

`npm test` runs 115 security and behaviour checks. `test:colleges` runs 73 more: college isolation, platform-administrator powers, suspension, branded templates (logo embedded), Excel/Word/PDF upload with error rows and duplicates, export and re-import, and per-student random papers. The checks include:
- forged CSRF tokens, cross-origin posts and stolen cookies,
- TOTP replay and brute-force lockout,
- role isolation and making sure no answer keys leak,
- the server-side tab limit, device lock, lobby and access code,
- step-up, read-only "open account", audit-chain verification and certificate checks,
- the permission grid, blocked downloads with admin alerts, the live window, room scans, and camera warnings closing an exam,
- a mixed paper with all seven question types: no answers or hidden tests leaked, the Run button, every type's marking, and the admin's match percentages.

## Project layout

```
server.js            API, security, exam engine, marking, SQLite storage (no dependencies)
runner.js            sandboxed compiler/runner for student programs (embedded or its own container)
lib/college-routes.js colleges, subjects + COs, question bank, bank-rule paper drawing
lib/qbank.js         branded templates (Excel/Word/CSV) and the tolerant question-file parser
lib/ooxml.js, zip.js Excel/Word reader + writer, zip (no dependencies)
lib/pdftext.js       text extraction from PDF files
public/              index.html, app.js, app.css: the client (served under a strict CSP)
scripts/backup.js    online database backup
test/api-test.mjs    security and behaviour test suite
test/college-test.mjs multi-college, question bank and random-paper tests
deploy/              Caddyfile, nginx.conf, systemd unit
Dockerfile, Dockerfile.runner, docker-compose.yml, .env.example
```

## Scaling notes

One Node process comfortably handles a few hundred candidates at once. Each sends a small 160×120 JPEG every 3 seconds, and the live wall uses server-sent events. For thousands of simultaneous candidates:
- run one instance per exam centre, or
- move live state to Redis and storage to Postgres. The data layer is the `saveU/saveE/saveA` functions in `server.js`.
