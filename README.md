# LAWA Firmware Upgrade

Dashboard for upgrading Cisco phones through CUCM (AXL/RIS) to the final CUCM load and then to MPP firmware for Webex Calling.

## Setup (Windows)
1. Install Python 3.10+ (tick "Add to PATH").
2. Download this repo (Code > Download ZIP) or `git clone`, then double-click **run.bat**. It creates a virtual environment, installs dependencies and opens https://127.0.0.1:8080 (HTTPS with a self-signed certificate; your browser shows a warning once - click Advanced > Continue, or run trust-cert.bat once to remove the warning).
3. Open the **Settings** tab and enter the CUCM publisher, AXL user, and template phone.

## Updating
Click **Check for updates** in the header. The app downloads the latest code from GitHub, keeps your `settings.json` and `phones.json`, and restarts itself. Bump the `VERSION` file when you publish a change.

## Team access over the network
`run.bat` listens on all network interfaces (HTTPS, port 8080). Teammates open `https://<this PC's name or IP>:8080` (the Settings > Network access card shows the exact addresses) and accept the self-signed certificate warning once.
- First time, Windows may ask to allow Python through the firewall - choose "Private networks". Or run `open-firewall.bat` once as administrator.
- Restrict who can connect: Settings > Network access (allowed IP addresses, networks like 10.1.2.0/24, or ranges). Everyone else gets "Access denied", logged in the Audit log. Empty list = no restriction.
- To listen on this PC only, set the environment variable `PHONEUPGRADE_HOST=127.0.0.1` before `run.bat`.
