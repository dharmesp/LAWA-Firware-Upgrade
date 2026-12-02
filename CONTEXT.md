# Project context & change log (LAWA Firmware Upgrade)

Living file: update it at the end of every work session. Newest entries go at the top of the Change log.

## Goal
Local web app (runs on the user's Windows laptop) that moves old Cisco phones through CUCM 14: add phone to CUCM (with line 1 DN so it registers) -> wait for registration -> upgrade to final CUCM-supported load -> migrate to MPP firmware (Webex Calling) -> delete from CUCM. Many phones monitored in parallel on a live dashboard.

## Current state (v1.1.6)
Repo: https://github.com/dharmesp/LAWA-Firware-Upgrade (branch `main`). Untested against a real CUCM or phones.

| File | Role |
|---|---|
| `app.py` | FastAPI backend, per-phone state machine, monitor loop (every 4s), SSE stream `/api/stream`, settings, update endpoints |
| `cucm.py` | Raw-SOAP AXL (`addPhone`, `updatePhone`, `doDeviceReset`, `removePhone`, `listDeviceDefaults`, `getPhone`), RIS `selectCmDevice`, TFTP port 6970 probe, phone web scraping (`/DeviceInformation`), model table `MODELS` |
| `updater.py` | Self-update: compares `VERSION` with GitHub raw, downloads repo zip, overwrites code (keeps `settings.json`, `phones.json`, `.venv`), restarts |
| `index.html` | Single-page UI: Dashboard + Settings, header update button |
| `run.bat` | Creates `.venv`, installs `requirements.txt`, starts on 127.0.0.1:8080 |
| `settings.json`, `phones.json` | Runtime data, gitignored (password stored in plain text locally) |

### Flow / state machine (`state` field)
`adding` -> `waiting_reg` -> `ready` (Stage 1 available: pick CUCM firmware + Upgrade, or Skip Stage 1) -> `upgrading` (stage1; AXL set load + hard reset, then verify) -> `stage2_ready` (phone back with IP + new version; MPP models only) -> `upgrading` (mpp) -> `done` (phone deleted from CUCM). `error` has Retry; `cancelled` via Cancel. Per-phone `s1`/`s2` = pending|running|done|skipped. Endpoints: POST /api/phones/{mac}/stage1, /stage1/skip, /stage2 (body {target}). Non-MPP models finish after Stage 1.
- User supplies only **MAC + model**. Phone IP comes from RIS once Registered; ping/web only start then; IP follows DHCP changes on re-registration.
- Stage 1 done = RIS Registered with LoadID == target (or web active load matches after 90s). MPP done = web active load matches / contains "MPP" after phone went down, or fallback after 6 min.
- After MPP: `removePhone` unless phone pre-existed in CUCM (never auto-deleted).
- AXL calls serialized by a lock with throttle back-off. Step timeout 25 min.

### Decisions
- Phone is added from explicit Settings fields (no template phone): Device Pool, Common Phone Profile, per-model button template (user example: "8851 SIP 1 Ln 9 SD"), optional Location/CSS/SIP/security profile. Security profile defaults to "Cisco <model> - Standard SIP Non-Secure Profile".
- Webex Calling MPP only for **7841 (needs HW V04+), 8851, 8832**. 8831 explicitly unsupported by Webex Calling; 79xx/69xx treated as no-MPP (7965/6921 status unconfirmed). Source: https://help.webex.com/en-us/article/qkwt4j/Supported-devices-for-Webex-Calling
- AXL has no "list installed loads": dropdown = device default + `ConfigFileCacheList.txt` on TFTP + "Extra load names" setting; typing a name is allowed.
- Updates via zip download (no git needed on user machines); repo must be public. Bump `VERSION` to publish an update.
- Never use `taskkill /IM python.exe` (killed unrelated processes risk; blocked by permissions).

## Unverified / risks (check on first real run)
- `addPhone` element order and `vendorConfig` `webAccess`=0; `vendorConfig` `loadServer` for the load server.
- AXL user needs role "Standard RealtimeAndTraceCollection" for RIS.
- Load-name regexes for 79xx/69xx families are guesses.
- MPP migration may need Cisco per-device migration code; not handled.
- MPP phones may not expose version on web without login.
- Update restart helper (`updater.restart`) untested end to end.

## Backlog / ideas
- Show CUCM device-defaults and TFTP loads status in Settings test.
- Per-phone "reset only" button; CSV import/export of results.
- Optional app login if hosted beyond the laptop.

## Change log
- **v1.1.6** (1) No browser autofill/remember: MAC box and bulk box autocomplete=off + unique names + MAC cleared on load/pageshow; AXL/SSH passwords are type=text with CSS text-security (so Chrome never sees a password field and cannot fill a saved username into the MAC box). (2) Removed top "Run Stage 1 / Run Stage 2" buttons and runAll(). (3) Row button "Remove" renamed "Delete from CUCM" with clear dialog (hidden when the phone is already gone from CUCM); "Dismiss" only removes the row.
- **v1.1.5** Fix: table header was `position:sticky` inside an overflow:hidden card so it floated over the first row (removed sticky). New "Change Stage 1" button (Stage 1 column, while state is stage2_ready) -> POST /api/phones/{mac}/stage1/reopen returns the phone to `ready` with s1=pending; refused (409) once Stage 2 runs. Phone version `rootfs88xx.x` is normalised to `sip88xx.x` (phonepage.clean).
- **v1.1.4** SSH strictly manual: only `ssh_fetch()` (called by Settings buttons "Save & test SSH" and "Refresh firmware list from CUCM") opens SSH. Dropdowns read the saved ssh_loads.json (`ssh_saved()`, read-only); no auto-fetch, no auto-retry, saved list no longer deleted when login changes. Add/delete phone, stages, page loads never touch SSH (verified with mocks: 0 connections until the button is pressed).
- **v1.1.3** Lower CUCM load. RIS already ONE batched call for all phones; now 5s while any phone is registering/upgrading, 20s when all are idle (RIS_FAST/RIS_IDLE). Existence check for new phones batched: phones added within 0.5s share ONE SQL query (cucm.existing_devices; falls back to getPhone if SQL not allowed). AXL calls paced: 0.3s between reads, 3s between writes (READ_GAP/WRITE_GAP; CUCM write throttle ~20/min). Firmware/profile lists cached 30 min (CACHE_TTL), "Load choices from CUCM" forces refresh. Measured with mocks: 6 parallel adds = 1 existence query + 6 addPhone; 10 dropdown loads = 1 device_defaults + 1 loads_in_use.
- **v1.1.2** Modern compact restyle (CSS block rewritten): white sticky top bar, pill tabs, rounded card table with sticky header, soft status pills, compact controls (12.5px), no fixed row height, single compact add-phone toolbar with "Run Stage 1 / Run Stage 2" for all ready phones, shorter button labels (Upgrade, Skip, Migrate to MPP), IP in monospace. Not visually verified (no screenshots possible here) - ask user for a screenshot if anything looks off.
- **v1.1.1** Removed horizontal scroll bar: table min-width (1560px) dropped, columns now percentage widths (8/11/7/13/17/17/19/8), overflow-x hidden, smaller table fonts/buttons. User does not want scroll bars - keep the table fitting the window.
- **v1.1.0** Guided two-stage flow: separate "Stage 1 - CUCM firmware" and "Stage 2 - MPP firmware" columns, each with its own dropdown and button(s) (Upgrade to this firmware / Skip Stage 1 / Migrate to MPP). Stage 2 stays locked until Stage 1 is done or skipped AND the phone is back registered with IP and new version. Replaced /api/phones/{mac}/submit. Top buttons: "Stage 1: upgrade all ready", "Stage 2: migrate all ready". Tested with mocked backend flow and a fake-DOM smoke test of 12 row states (scratchpad smoke.js, run with VS Code node).
- **v1.0.24** SSH is used once: firmware list from `file list tftp *.loads` saved to ssh_loads.json (gitignored, kept across updates/restarts), reused for all dropdowns, page loads and phone adds. Refetched only via "Refresh firmware list from CUCM" button (POST /api/loads/refresh-ssh) or when SSH host/user/password or CUCM host change; failures are not retried for 5 min. Settings shows when the list was fetched.
- **v1.0.23** Layout: header row was given the 112px row height (big gap above first phone) - height now only on tbody rows; shorter dropdown placeholders. Phone version cleaned to the load name (root@sip88xx.x -> sip88xx.x) via phonepage.clean(). Headless Chrome screenshots do not work in this environment.
- **v1.0.22** Skip Stage 1: Stage 1 dropdown first option "Skip Stage 1 (already on correct firmware)"; hint text under targets ("Stage 1 will be skipped" / "already on this firmware"); backend already skips satisfied steps. Separate "CUCM SSH login" Settings card (ssh_host, ssh_user, ssh_password, own "Save & test SSH" button -> POST /api/settings/test-ssh); SSH host defaults to the publisher.
- **v1.0.21** (1) Optional SSH listing of ALL TFTP loads (`sshloads.py`, paramiko; Settings: OS admin user/password -> `file list tftp *.loads`), filtered per model family; test shows in Settings test. (2) Target firmware: Stage 1 = real dropdown of CUCM (non-MPP) loads, Stage 2 = dropdown of MPP loads (name contains "MPP") - replaced datalist inputs that filtered to one value. (3) Layout stability: table-layout fixed with colgroup widths, fixed row height, identical innerHTML writes skipped (global setter patch; use replaceChildren() to clear), log text only rewritten when changed.
- **v1.0.20** Firmware dropdown sources extended: AXL executeSQLQuery on device (+typemodel) for every load already assigned to phones of that model, and defaults table (load + inactive load), plus TFTP cache list and Settings extra loads. No AXL call lists ALL installed loads (researched). Idea not built: SSH `file list tftp *.loads` with OS-admin account (needs paramiko).
- **v1.0.19** Firmware display split: phone web page gives ACTIVE version only (new phonepage.py: DeviceInformationX XML + HTML labels by priority, load-name and MPP fallbacks, diagnostics + "show details" via /api/phones/{mac}/web-raw); CUCM (RIS) gives active + inactive load, printed in a separate "CUCM" block (cucm_load, cucm_inactive). RIS merge: a phone listed on several nodes keeps the Registered entry (fixes false "UnRegistered"). Web diag after 3 failed reads. NOTE for devs: the editing tool collapses double backslashes in commands - build regexes with chr(92) or write files with the Write tool.
- **v1.0.18** User: stuck on "looking up IP in CUCM" - RIS failures were swallowed. Now: RIS errors shown in the row (IP cell + progress line), "CUCM has no record yet" vs "status X" distinguished, Refresh IP dialog has "Show raw CUCM answer" (GET /api/phones/{mac}/ris-raw). RIS SOAPAction changed to the documented `http://schemas.cisco.com/ast/soap/action/#RisPort#SelectCmDevice` (old "selectCmDevice" suspected cause - UNCONFIRMED). Also verified page JS with VS Code node --check.
- **v1.0.17** User reported IP fetched but not shown on page. Changes: IP now taken from RIS whatever the status (was Registered only); RIS load now read from `ActiveLoadID` (was wrong tag `LoadID` => cucm_load always empty, would break stage-1 detection); per-row try/catch in render so one error cannot hide a row; Refresh IP dialog shows RIS status, IP, ping, web. Root cause of the display issue NOT confirmed - ask user for Refresh IP dialog text + browser console (F12) errors if it persists. Tools tip: VS Code Code.exe with ELECTRON_RUN_AS_NODE=1 works as node for `--check`.
- **v1.0.16** Phones need a DN to register: every added phone gets line 1 = DN 8184426593 in partition VNY_Phones_PT (Settings: assign_line, line_dn, line_partition; partition pick-list via listRoutePartition). Same shared DN on all phones; AXL creates the DN if missing. removePhone leaves the DN in CUCM. Replaces earlier "no lines" decision.
- **v1.0.15** Live feel: local ping+web checks every 2s (TICK), RIS every 5s (RIS_EVERY; CUCM RIS limit ~15 req/min), spinners while looking up IP / reading phone web page, yellow flash when IP or firmware changes, "checked Ns ago", pulsing live dot, log events when IP/web/firmware first seen. New "Refresh IP" button in the IP cell -> POST /api/phones/{mac}/refresh (immediate RIS query; toast or "No IP from CUCM yet" dialog).
- **v1.0.14** No browser-level alert/confirm anywhere: all action buttons (Add, Submit, Submit all, Retry, Cancel, Remove, Dismiss, Save settings) use in-page dialogs for confirmations/errors and toasts for success; global handler shows a dialog for unexpected errors. Helpers: dialog(), toast(), act() in index.html.
- **v1.0.13** Built-in defaults from the user's CUCM add-phone screenshots: Device Pool LAX_PHONES_01_DP, Common Phone Profile CP-8851-BG-EMR, 8851 button template "8851 SIP 1 Ln 9 SD", Location Hub_None, SIP Standard SIP Profile, Owner Anonymous. Blank saved values fall back to these (fill_defaults in app.py).
- **v1.0.12** More mandatory CUCM fields as Settings: Owner (Anonymous default, or User + Owner User ID -> `ownerUserName`), SIP Profile * and Device Security Profile * (per model) now shown prefilled with defaults (Standard SIP Profile; "Cisco <model> - Standard SIP Non-Secure Profile"), Location prefilled Hub_None, button template per model prefilled. UNVERIFIED: Anonymous owner is sent by omitting ownerUserName; if CUCM still demands an owner, adjust.
- **v1.0.11** Adding a phone now first checks CUCM (getPhone): if SEP<MAC> exists the add is refused (HTTP 409) and the UI shows a popup; nothing is changed in CUCM. Added per-row Cancel (state `cancelled`; dialog: keep going / cancel keep in CUCM / cancel and delete from CUCM; in-flight tasks guarded). Pre-existing phones are no longer adopted.
- **v1.0.10** Replaced template-phone cloning with explicit mandatory fields in Settings (Device Pool*, Common Phone Profile*, per-model Phone Button Template*, optional Location/CSS/SIP/security profile) with pick-lists loaded from CUCM (`/api/cucm/options`). Description is now "temp phone for upgrade - <MAC>". Location defaults to Hub_None, SIP profile to Standard SIP Profile.
- **v1.0.9** Test release only (version bump) to verify the in-app update on a remote PC running 1.0.8.
- **v1.0.8** Ctrl+C fix: SSE streams end on shutdown, `--timeout-graceful-shutdown 3`, run.bat uses `<nul` (no "Terminate batch job" prompt) and only pauses on error. Update restart uses the real request port. Version lookup now uses GitHub API first (raw CDN served stale versions to Python). Verified on a scratch copy: apply + automatic restart back online in ~7s, no manual restart.
- **v1.0.7** Update flow now uses an in-page modal window (Software Update dialog: checking, update available v-old to v-new with Later/Update now, progress, restart, errors) instead of browser alert/confirm; auto-prompts on page load when an update exists.
- **v1.0.6** Added update.bat + update_cli.py: update from the command line when the in-app button is unavailable (installs deps, runs updater). Does not restart the app.
- **v1.0.5** Corporate SSL inspection broke GitHub calls (CERTIFICATE_VERIFY_FAILED). Added `truststore` (Windows cert store) injected at start of app.py and updater.py; run.bat now runs pip install -r each start so new deps arrive.
- **v1.0.4** Update check: clearer error when repo is private (GitHub raw returns 404). Repo is currently PRIVATE, so in-app update cannot work until it is made public.
- **v1.0.3** run.bat rewritten: venv creation was broken by an escaped &; now creates .venv, installs requirements, opens browser after 3s.
- **v1.0.2** 8851 (preferred model) listed first and preselected in the model dropdown (order of `MODELS` in cucm.py).
- **v1.0.1** Fixed JS syntax error in index.html (newline inside string in checkUpdate) that broke the whole page: model dropdown was empty, nothing loaded.
- **2026-12-02 v1.0.0** Initial build: AXL/RIS/ping/web monitoring, dashboard, settings, MPP stage. IP made CUCM-sourced (not user-entered). Added GitHub self-update (`updater.py`, header button), README, `.gitignore`, venv + `run.bat`. Pushed to GitHub. Added this CONTEXT.md.
