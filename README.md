# Justice & Co. — Task 3 OWASP Security Testing

Localhost-only security assessment of a deliberately vulnerable Python/SQLite training portal using generated sample records. This repository documents the Task 3 findings. No real law firm or Ezitech portal was tested.

## Contents

- [`findings.md`](findings.md) — five numbered findings with verification status, impact, request/response excerpts, CVSS v3.1 scores/vectors, reproduction steps and remediation.
- [`evidence/`](evidence/) — redacted Burp Suite and browser screenshots (16 PNGs; first 14 from the uploaded Word document and the last two from previously supplied conversation screenshots).
- `Task3-Evidence-Under3MB.pdf` — consolidated redacted evidence for the internship portal (not required for source reproduction).

## Reproduce locally

Use the code and README from your Task 1 repository `justice-co-portal-pentest-lab`. On your authorized Ubuntu VM:

```bash
cd ~/justice-co-portal-task1
python3 seed_data.py --force  # resets to generated sample data, only if you intend to discard local test entries
python3 app.py
```

Browse `http://127.0.0.1:5000` inside the VM with Burp Suite configured for that browser. Use the generated sample user and admin accounts from the Task 1 lab README. Run only the bounded manual tests detailed in [`findings.md`](findings.md). Preserve a clean backup and **never expose the service outside loopback**.

## Reproduction and evidence caveats

The proof screenshots were captured from the self-owned training portal. Unverified findings are explicitly identified as such; the possible CVSS impacts are conditional. A source-assisted SQLite reproduction of JC-01 was performed separately from the user's Burp screenshots and is identified accordingly. The screenshot set is not a full raw HTTP archive. Browser-only snapshots are used where the Word source did not include full HTTP requests. No retest/fix is claimed at Task 3.

## Redaction and privacy

Published screenshots use pixel-level replacement of session cookie values and form password values. These files should not be confused with or substituted for your original private captures. Do not commit database `.db` files, backups, authentication secrets, or unredacted captures.
