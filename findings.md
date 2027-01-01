# Justice & Co. — Task 3 OWASP Assessment Findings

**Engagement:** Fictional Justice & Co. Law Associates portal · **Tester:** Cyber Security Intern · **Target:** `http://127.0.0.1:5000` only · **Date of evidence:** 1 January 2027 · **Data:** generated sample records only.

## Executive overview

This assessment covers only the self-owned, intentionally imperfect Python/SQLite training application. It is **not** a test of a real law firm or the Ezitech portal. Five numbered findings are documented below: three supported by application/code or execution evidence and two whose exploitability is not fully verified. The user-supplied Burp screenshots and browser captures are in [`evidence/`](evidence/). Original session cookies and the displayed password have been permanently masked in published images.

| ID | Finding | Status | CVSS v3.1 base score* |
|---|---|---|---|
| JC-01 | SQL injection in case-status reference lookup | Verified in source and independent local SQLite reproduction; complete result list not shown in user's Burp screenshot | **6.5 Medium** |
| JC-02 | IDOR: cross-client case detail disclosure | **Verified** from uploaded Burp and case-detail evidence | **6.5 Medium** |
| JC-03 | Stored XSS in admin case description | **Verified** by `LAB-XSS` alert on admin page | **5.4 Medium** |
| JC-04 | Missing CSRF token / Origin validation on intake submission | Tokenless request accepted; **cross-site exploit unverified** | **4.3 Medium, provisional** |
| JC-05 | No demonstrated login attempt throttling | Three invalid attempts returned 401; **brute-force impact unverified** | **5.3 Medium, hypothetical** |

*Scores describe possible impact in an ordinary network-deployed application, **not realized harm in this localhost-only lab**. For unverified items, the vector/score is conditional, and must be reassessed when the missing evidence is obtained. Calculation follows the [FIRST CVSS v3.1 specification](https://www.first.org/cvss/v3-1/specification-document).

---

## JC-01 — SQL injection in case-status lookup

- **Status:** **Verified, source-assisted.** The user's Burp screenshot shows altered response length but does not itself show all returned rows. Independently, the source `app.py` and a disposable copy of its generated SQLite database were checked: a normal reference selected **1** record; the same query construction with the test input selected **9** generated records. This independent reproduction is **not** a capture from the user's Ubuntu VM.
- **Endpoint and parameter:** `GET /case-status?ref=...`; `ref`.
- **Reproduce in authorized localhost lab:** Sign in as `sample_client_01`, browse `GET /case-status?ref=DEMO-2026-001`, then in Burp Repeater change `ref` to the URL-encoded input below. Compare results and response content.

```http
GET /case-status?ref=DEMO-2026-001 HTTP/1.1
Host: 127.0.0.1:5000
Cookie: justice_sid=[REDACTED]

HTTP/1.0 200 OK
Content-Length: 1455
```

```http
GET /case-status?ref=%27%20OR%201%3D1%20--%20 HTTP/1.1
Host: 127.0.0.1:5000
Cookie: justice_sid=[REDACTED]

HTTP/1.0 200 OK
Content-Length: 2353
```

- **Root cause (source review):** SQL statement constructed by concatenating `ref` into `WHERE reference LIKE '%...%'` instead of binding a parameter.
- **Impact:** A logged-in user could alter case-search logic and enumerate other synthetic case references; in a real system, this would undermine confidentiality. No data alteration or real-data compromise was demonstrated.
- **CVSS v3.1:** **6.5** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`. Confidentiality impact is a conservative potential scenario, not a claim of sensitive real data exposure.
- **Remediation:** Parameterize SQLite query with `WHERE reference LIKE ?` and pass `('%' + ref + '%',)`; restrict case search results to the authenticated user's permitted records. Add regression tests.
- **Evidence:** [`01-sqli-normal-request.png`](evidence/01-sqli-normal-request.png), [`02-sqli-modified-request.png`](evidence/02-sqli-modified-request.png).

## JC-02 — IDOR / missing ownership check

- **Status:** **Verified** — authenticated Client 01 requested Client 02's case and obtained the case details.
- **Endpoint:** `GET /case/<id>`.
- **Reproduction:** Login with generated `sample_client_01` credentials. Request own `/case/1` as baseline; using the **same session**, request `/case/5` belonging to `sample_client_02`. Do not switch accounts between requests.

```http
GET /case/5 HTTP/1.1
Host: 127.0.0.1:5000
Cookie: justice_sid=[REDACTED]

HTTP/1.0 200 OK
Content-Type: text/html; charset=utf-8

... Reference: DEMO-2026-005
... Client: Sample Client 002
```

- **Root cause:** Detail query filters only by case `id`; it omits `owner_id` for a normal client account.
- **Impact:** A client could read another client's case metadata and description. Only fictional records were involved in this lab.
- **CVSS v3.1:** **6.5** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`.
- **Remediation:** Enforce ownership in the SQL query (`WHERE c.id=? AND c.owner_id=?`) for client-role users; apply explicit role checks for administrative access, return 403/404 as appropriate, and test with distinct user sessions.
- **Evidence:** [`05-idor-own-case-request.png`](evidence/05-idor-own-case-request.png), [`06-idor-other-case-request.png`](evidence/06-idor-other-case-request.png), [`07-idor-other-client-data.png`](evidence/07-idor-other-client-data.png).

## JC-03 — Stored XSS on admin dashboard

- **Status:** **Verified** — a generated intake description caused the browser to show `LAB-XSS` alert at `/admin` when viewed as the administrator.
- **Location:** Intake `description` field → admin case-list display.
- **Reproduction:** Logged in as a sample client, submit a synthetic intake with the benign lab proof below in description; log out; sign in with the lab admin; visit `/admin` and observe the JavaScript alert.

```html
<img src=x onerror=alert('LAB-XSS')>
```

```http
POST /intake HTTP/1.1
Host: 127.0.0.1:5000
Cookie: justice_sid=[REDACTED]
Content-Type: application/x-www-form-urlencoded

...description=%3Cimg+src%3Dx+onerror%3Dalert%28%27LAB-XSS%27%29%3E

HTTP/1.0 303 See Other
Location: /case/11
```

- **Observed behavior:** Individual client case detail page displayed payload as literal text; admin page executed it. The attached alert screenshot supports the admin-specific impact; the provided DOCX does not contain a clear paired `GET /admin` raw HTTP response showing the injected fragment.
- **Impact:** Client-created content can execute script in an admin's browser when the admin reviews submissions, potentially allowing actions in the admin's session.
- **CVSS v3.1:** **5.4** — `CVSS:3.1/AV:N/AC:L/PR:L/UI:R/S:C/C:L/I:L/A:N`.
- **Remediation:** HTML-escape `description` in admin dashboard (`html.escape(..., quote=True)`); optionally add CSP as defense in depth. Do not render untrusted strings as raw HTML.
- **Evidence:** [`08-xss-client-view-escaped.png`](evidence/08-xss-client-view-escaped.png), [`09-xss-admin-alert.png`](evidence/09-xss-admin-alert.png).

## JC-04 — Missing CSRF defenses on case intake

- **Status:** **Partly verified / cross-site exploitation unverified.** The request without a CSRF token, Origin or Referer header was accepted, but only with a valid same-site session cookie directly supplied through Burp Repeater. This does **not** establish that an attacker-controlled page can cause the victim's browser to send the cookie.
- **Endpoint:** `POST /intake`.
- **Reproduction:** Login as a sample client, capture a normal intake POST and note its `303` response; send a modified POST with generated values and remove `Origin` and `Referer`. Keep the authorized session cookie. Observe the redirect to a new generated case.

```http
POST /intake HTTP/1.1
Host: 127.0.0.1:5000
Cookie: justice_sid=[REDACTED]
Content-Type: application/x-www-form-urlencoded

title=CSRF-Test-02&category=Consultation&description=Local+security+test

HTTP/1.0 303 See Other
Location: /case/13
```

- **Impact if exploitable:** Unwanted submission of a synthetic case on behalf of an authenticated user. SameSite=Lax may limit ordinary cross-site POST cookie sending; full browser reproduction still needed.
- **CVSS v3.1:** **4.3 conditional** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N`. This is a hypothetical scenario until browser cross-site behavior is demonstrated.
- **Remediation:** Add a session-bound unpredictable CSRF token and verify it server-side; validate Origin/Referer for state-changing requests as defense in depth; preserve SameSite protections.
- **Evidence:** [`11-csrf-normal-post.png`](evidence/11-csrf-normal-post.png), [`12-csrf-no-origin-referer.png`](evidence/12-csrf-no-origin-referer.png), [`10-csrf-sample-case.png`](evidence/10-csrf-sample-case.png).

## JC-05 — Login attempt throttling not demonstrated

- **Status:** **Unverified as an exploitable weakness.** Three failed local login submissions returned `401 Unauthorized`; no temporary lockout was observed in that limited sample. Source review shows no lockout/rate-limiting logic, but this does not prove large-scale password guessing is viable or that a deployment lacks external controls.
- **Endpoint:** `POST /login`.
- **Reproduction:** On localhost only, send three invalid passwords for a generated sample account and compare response status and timing; do not perform mass attempts.

```http
POST /login HTTP/1.1
Host: 127.0.0.1:5000
Content-Type: application/x-www-form-urlencoded

username=sample_client_01&password=[REDACTED]

HTTP/1.0 401 Unauthorized
```

- **Potential impact:** Without throttling at an actual exposed login endpoint, automated guessing could increase the chance of account compromise. The three safe attempts neither confirm that outcome nor establish a successful attack.
- **CVSS v3.1:** **5.3 hypothetical** — `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`; not a confirmed local exploit score.
- **Remediation:** Add account/IP-aware rate limits, timed backoff and alerting; consider multi-factor authentication if the application is ever deployed beyond a toy lab.
- **Evidence:** [`16-login-failed-attempts.png`](evidence/16-login-failed-attempts.png).

---

## Additional security-control observations (not counted as confirmed findings)

**Session logout:** Before logout a case request received `200 OK`; replaying the old session after logout returned `303` with `Location: /login`. This indicates the logout invalidation control worked for that test. Evidence: [`13-session-before-request.png`](evidence/13-logout-before-request.png), [`15-session-after-request.png`](evidence/15-logout-after-request.png).

**Session cookie attributes:** The login response contained `HttpOnly; SameSite=Lax; Path=/`, but not `Secure`. Because this intentionally uses plain HTTP on loopback, it is an **environment-specific hardening observation**, not an established remote exposure. For any HTTPS deployment, issue the cookie with `Secure` and enforce HTTPS. Evidence: [`14-login-session-cookie.png`](evidence/14-login-session-cookie.png).

**Scope/limitations:** Only synthetic users and cases were used, and all network targets in user-provided screenshots are `127.0.0.1:5000`. This is not a production assessment. Session values and passwords in the public evidence package were removed at pixel level. The source code included in the earlier Task 1 ZIP was consulted to explain root causes; it was not modified as part of this Task 3 findings report.

## Next-step checklist

1. For strongest SQLi evidence, capture the **Results (1)** versus **Results (9)** portion of the case-status response in the user's own local VM, with both requests visible.
2. Capture the injected **admin HTTP response** in Burp as well as the browser `LAB-XSS` alert.
3. Retain the full redacted raw HTTP captures, if available, alongside the PNG screenshots; the snippets above are transcriptions, not full raw response dumps.
4. Commit `findings.md`, `README.md`, and `evidence/` with clear messages. Task 4 should implement the fixes and retest them.
