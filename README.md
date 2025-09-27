
## Overview

This repository is a collection of defensive detection modules, analytic searches, and test artifacts intended for security monitoring and incident response. Each folder contains a focused detection pack (rules, searches, documentation, and optional test cases). The goal is to keep each detection self-contained and easy to review, test, and deploy.

**Important:** This repository contains defensive detections and analytics only. It does **not** include tools, scripts, or instructions intended to perform offensive activity. 

---

## Current modules

- `vss-cred-harvest-detector/` — Behavioral detection for credential-harvest activity leveraging Volume Shadow Copy (`WMIC` / `vssadmin`) and suspicious PowerShell execution patterns. See `vss-cred-harvest-detector/README.md` for details.
    

