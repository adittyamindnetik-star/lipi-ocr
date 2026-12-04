<p align="center"><img src="assets/dpsl-logo.png" alt="DPSL" width="96"></p>

# DPSL — Employee & Document Management

Employee biodata (জীবন বৃত্তান্ত) and document management for **Dhaka Property Services Limited** (ঢাকা প্রপার্টি সার্ভিসেস লিঃ).
The whole application is one file, `index.html`.

## What it does

**Employee management**
- Directory built for thousands of employees (tested with 4,000): search by name, employee no., NID, mobile or district; filter by designation, site and status; paging; CSV export.
- Biodata form with every field of DPSL's paper form — personal details, permanent address, identity and physical details, education, experience, spouse, emergency contact, brothers and sisters, children, people who can identify the employee, declaration with on-screen signature, and recommender. Photo upload, autosave, NID and mobile checks, completion %.
- The filled form in the exact two-page A4 layout of the paper form: *Download PDF* or *Print*. Approving a form saves its PDF to the employee's documents.
- Workflow: HR creates and edits any form; employees sign in and fill their own; *Submit to HR* → *Approve* or *Return for changes*.

**Documents**
- Per-employee documents: any number of uploads at any time (photos, scans, PDFs, Office files, up to 25 MB each), by category, grouped by upload date; view, download, delete, extract text.
- *Employee documents* searches every employee's files.
- *Digitized documents*: folders, document types, tags, reference numbers, full-text search with highlights, notes, check-out / check-in, version history with restore, activity log, password-protected expiring share links (AES-256-GCM inside the link), backup and restore.

**Capture & digitize**
- Photos, scans and PDFs in Bangla and English; automatic straightening, crop, clean-up; text extraction with confidence per word; PDFs with built-in text are read directly.

**Administration**
- Analytics, all digitized documents, users and access (Admin, HR, Records staff, Employee), settings, and an audit trail with CSV export.

## Sign-in

- Built-in administrator: username `mindnetik` (the password is stored in `index.html` only as a salted PBKDF2-SHA256 hash, in the `BUILTIN` constant). To change it, generate a new salt and hash:

  ```bash
  python3 -c "import hashlib,os,base64;p=input('New password: ').encode();s=os.urandom(16);print('salt:',base64.b64encode(s).decode());print('hash:',base64.b64encode(hashlib.pbkdf2_hmac('sha256',p,s,210000,32)).decode())"
  ```
- Staff and employee accounts are created by administrators; there is no public sign-up. Five wrong attempts lock sign-in for 10 minutes; automatic sign-out after inactivity is set in Settings.

## Hosting

**GitHub Pages:** Settings → Pages → *Deploy from a branch* → `main`, `/ (root)`. After each push, hard-refresh (Ctrl+Shift+R / Cmd+Shift+R); the sign-in page shows the version.

**Storage.** On a static host there is no server, so data is kept in each browser (IndexedDB / localStorage) — use *Back up* / *Restore* to move it between computers. All employee reads and writes go through one object, `DP`, in `index.html`: to deploy on DPSL's own server, replace its methods with calls to the server's API.

> Sign-in checks run in the browser. For production use with real employee data, move accounts, password checks and storage to DPSL's server.

## Files

```
index.html              the application
models/*.traineddata    Bangla and English language files (hosted sites)
models/*.b64.txt        the same files in base64
assets/dpsl-logo.png    DPSL logo
```

Language files: Tesseract `tessdata_fast` (Apache License 2.0). Text engine: tesseract.js (Apache License 2.0). PDF reading: pdf.js (Apache License 2.0).
