# 📦 Project Submission Manifest

Use this checklist to ensure you include all necessary files in your final MSc submission `.zip` file.

## Core Application Code
- [x] `dashboard/` (The main Django App)
    - [x] `app/`
    - [x] `manage.py`
    - [x] `db.sqlite3` (Included with pre-populated attack logs)

## AI Models (CRITICAL)
> ⚠️ **DO NOT FORGET THESE.** The app will crash without them.
- [x] `models/`
    - [x] `rf_model.pkl` (The trained Random Forest)
    - [x] `encoders.pkl` (The data pre-processors)
    - [x] `accuracy.json`

## Documentation
- [x] `README.md` (Project manual)
- [x] `requirements.txt` (List of libraries)
- [x] `VIVA_CHEAT_SHEET.md` (For your presentation)
- [x] `walkthrough.md` (Proof of testing - **Generated & Included**)

## Setup Scripts
- [x] `src/train_model.py` (Script used to generate the models)
- [x] `dashboard/app/management/commands/sniff_packets.py` (Live Sniffer Logic)

## How to Verify Before Zipping
1.  Copy your project folder to a new location (e.g., `Desktop/Test_Submission`).
2.  Delete your virtual environment folder (`.venv` or `env`).
3.  Try to run it:
    ```bash
    pip install -r requirements.txt
    python dashboard/manage.py runserver
    ```
4.  If it works, zip it!

**Good luck with your submission!** 🎓
