<p align="center"><img src="assets/mindnetik-logo.png" alt="Mindnetik" width="220"></p>

# Lipi OCR

Bangla (বাংলা) and English text recognition for photos, scans and PDFs — a Mindnetik product.
The whole app is one file, `index.html`.

## DPSL module — employee biodata and document vault (v3.0)

Built for Dhaka Property Services Ltd (DPSL), shown in the app's sidebar above Lipi OCR.

- **Employee directory** for thousands of employees (tested with 4,000): search by name, employee no., NID, mobile or district; filter by designation, site and status; paging; CSV export.
- **জীবন বৃত্তান্ত (biodata) form** with every field of DPSL's paper form: personal details, permanent address, identity and physical details, education, experience, spouse, emergency contact, brothers and sisters, children, people who can identify the employee, declaration with on-screen signature, and recommender. Photo upload, autosave, checks on NID and mobile numbers, completion %.
- **Exact form as PDF**: the filled form is drawn in the same A4 two-page layout as the paper form. *Download PDF* (direct download when online) or *Print* (Save as PDF). Approving a form also saves its PDF into the employee's documents.
- **Workflow**: HR creates and edits any form; employees log in and fill their own; *Submit to HR* → *Approve* or *Return for changes* with a note.
- **Documents per employee**: upload any number of files at any time (photos, scans, PDFs, Office files, up to 25 MB each), by category (NID copy, certificates, police verification, medical, contracts…), grouped by upload date, view, download, delete; *Read text* sends an image to Lipi OCR. A **Document vault** searches every employee's files.
- **Roles**: Admin (everything), HR (DPSL + scanning), Lipi staff (scanning only), Employee (own biodata and documents only). Employee logins are created from each employee's page.
- **Demo data**: *Load demo data* creates 4,000 clearly marked sample employees for presentations; *Clear demo data* removes them.

**Storage.** For the demo everything is kept in the browser (IndexedDB). All DPSL reads and writes go through one object, `DP`, in `index.html` — to deploy on DPSL's server, replace its methods with calls to the server's API.

## Features

- **Sign-in required.** No public sign-up. A built-in administrator account plus staff accounts that admins create.
- **Scan workspace.** Drag and drop, file picker, phone camera, paste (Ctrl+V), multi-page PDFs, batch queue.
- **Image clean-up.** Automatic straightening, fine-angle slider, crop, rotate, contrast, brightness, black-and-white, sharpen, invert.
- **Two engines.**
  - *Standard* — Tesseract running in the browser (needs the language files in `models/`).
  - *Precision AI* — available when the app runs as a claude.ai artifact.
  - *Smart* — Standard first; pages below a confidence threshold are re-read by Precision AI.
- **Review tools.** Word boxes coloured by confidence, click a word to jump to it, text tools (Bangla ↔ English digits, join lines, tidy spaces, Unicode fix).
- **PDFs.** Every page is imported. If a PDF already contains text (e.g. exported from Word), that text is used directly — exact and instant; press *Re-read this page* to OCR the image instead.
- **Export.** Copy, `.txt`, `.md`, `.json` per page, or **Export** the whole batch as one `.txt`.
- **My documents.** Saved scans with full-resolution page images, search, reopen and re-read. **Back up** downloads everything (with images) as one `.json`; **Restore** loads it on another computer.
- **Document management** (v2.0):
  - **Folders, document types, tags and reference numbers** on every document; folder rail with counts, rename and remove.
  - **Full-text search** across text, names, tags, notes, folder and reference number, with highlighted snippets; card and list views; sort by date, name or confidence.
  - **Notes** (annotations) that sit beside a document and never change its text.
  - **Check-out / check-in**: a checked-out document can only be saved by the person who checked it out (admins can force check-in).
  - **Version history**: every save that changes the text keeps the previous version (last 20) — view and restore.
  - **Activity log** per document, and an admin **Audit trail** (sign-ins, failed sign-ins, views, edits, deletions, exports, sharing, user and settings changes) with CSV download.
  - **Access control**: members see only their own documents; admins see everyone's.
  - **Secure share links**: password-protected, expiring links that open without a Lipi account. The text is encrypted with AES-256-GCM inside the link itself (nothing is stored on a server).
- **Admin panel.** Overview dashboard, all documents, users and access (add, reset password, change role, suspend, delete), app settings (default engine and language, Smart threshold, batch limit, auto-sign-out, auto-corrections, notice banner, language-file installer, engine health check).

## Sign-in

| Account | Username | Notes |
|---|---|---|
| Built-in admin | `mindnetik` | Password is set in `index.html` as a salted PBKDF2-SHA256 hash (`BUILTIN` constant). It cannot be changed from inside the app. |
| Staff | their email | Created by an admin with a temporary password; they set their own on first sign-in. |

Security behaviour: 5 wrong attempts lock sign-in for 10 minutes; "Keep me signed in" lasts 7 days, otherwise the session ends with the tab (max 12 h); automatic sign-out after inactivity (default 30 min, set in App settings); suspending, deleting or resetting a user signs them out.

### Changing the built-in password

Generate a new salt and hash and replace `salt` and `hash` in the `BUILTIN` constant:

```bash
python3 -c "import hashlib,os,base64;p=input('New password: ').encode();s=os.urandom(16);print('salt:',base64.b64encode(s).decode());print('hash:',base64.b64encode(hashlib.pbkdf2_hmac('sha256',p,s,210000,32)).decode())"
```

## Language files (Standard engine)

Bangla and English are included in `models/`:

- `ben.traineddata`, `eng.traineddata` — used when the site is hosted (GitHub Pages or any web server).
- `ben.b64.txt`, `eng.b64.txt` — the same files in base64, used when the app runs as a claude.ai artifact.

To swap in a different model (e.g. the larger [tessdata_best](https://github.com/tesseract-ocr/tessdata_best) Bangla), replace `models/ben.traineddata` and regenerate the base64 copy:

```bash
base64 -w 0 models/ben.traineddata > models/ben.b64.txt
```

The engine program itself (tesseract.js 5.1.1) and the PDF reader (pdf.js 3.11.174) load from public CDNs (cdn.jsdelivr.net, cdnjs.cloudflare.com), so computers need internet access the first time.

## Running it

### GitHub Pages (how Mindnetik uses it)

Repository → **Settings → Pages** → Source: *Deploy from a branch* → Branch `main`, folder `/ (root)` → Save.
The app is then at `https://<user>.github.io/lipi-ocr/`. Every push to `main` redeploys in a minute or two; hard-refresh (Ctrl+Shift+R / Cmd+Shift+R) to get the new version — the sign-in screen shows the version number.

On a static host there is no server, so:

- documents, settings and staff accounts are stored **in each browser** (IndexedDB / localStorage) — they do not sync between computers;
- use **Back up** / **Restore** in *My documents* to move documents (and, for admins, staff accounts) to another computer;
- Precision AI and Smart are hidden (they only exist inside claude.ai);
- the built-in `mindnetik` admin works on every computer.

### claude.ai artifact

Accounts, documents and settings are stored in the artifact's shared database and images in its asset store, so they are shared by everyone the artifact is shared with. Precision AI and Smart are available.

> **Important:** sign-in checks run in the browser. For real client data on your own hosting, move accounts, password checks and document storage to a server.

## Files

```
index.html               the app
models/*.traineddata     Bangla and English language files (hosted sites)
models/*.b64.txt         the same files in base64 (claude.ai artifact)
assets/mindnetik-logo.*  brand logo
```

© Mindnetik
