# LAWA Firmware Upgrade

Dashboard for upgrading Cisco phones through CUCM (AXL/RIS) to the final CUCM load and then to MPP firmware for Webex Calling.

## Setup (Windows)
1. Install Python 3.10+ (tick "Add to PATH").
2. Download this repo (Code > Download ZIP) or `git clone`, then double-click **run.bat**. It creates a virtual environment, installs dependencies and opens http://127.0.0.1:8080.
3. Open the **Settings** tab and enter the CUCM publisher, AXL user, and template phone.

## Updating
Click **Check for updates** in the header. The app downloads the latest code from GitHub, keeps your `settings.json` and `phones.json`, and restarts itself. Bump the `VERSION` file when you publish a change.
