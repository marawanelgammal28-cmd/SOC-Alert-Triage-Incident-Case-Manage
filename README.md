# SOC Alert Triage & Incident Case Manager

This repository has been initialized for the University of East London / European Universities in Egypt CyberOps Project 1.

## Publish the complete source tree

The complete PDF-compliant source project is currently available as a ZIP from the project workspace. The GitHub connection used for this session can create and update text files, but cannot transfer a local ZIP or recursively upload local folders. To publish the full source tree, download and extract the complete project ZIP, open PowerShell in the extracted `soc_alert_triage_manager` folder, and run the included `publish_to_github.ps1` script.

The script clones this repository, copies the complete source tree while excluding local databases, virtual environments, caches, and secrets, then commits and pushes the files to `main`. Git may prompt you to authenticate.

## Deployment

After the source files are published, create a Streamlit Community Cloud app using this repository, the `main` branch, and `app.py` as the app entry point. Install dependencies from `requirements.txt`.

## Project boundaries

- Uses synthetic training data only.
- No live SIEM/EDR integrations, threat-intelligence APIs, or external network lookups.
- No automated host isolation or firewall blocking.
- Local SQLite persistence; do not commit database files or credentials.
