# Email Threat Analyzer 

## Overview
A lightweight, Python-based security tool designed to automate the initial triage of suspicious emails. This web application parses raw email headers, validates security protocols, and uses generative AI to translate complex technical telemetry into a user-friendly summary.

## Core Features
* **Header Parsing:** Extracts routing data, origin IPs, and claimed sender information.
* **Spoofing Detection:** Validates SPF, DKIM, and DMARC alignment.
* **Threat Intelligence:** Integrates with the AbuseIPDB REST API for real-time IP reputation scoring.
* **AI Triage:** Utilizes Google's Gemini LLM to generate plain-English executive summaries of the technical findings.

## Technology Stack
* **Frontend:** Streamlit
* **Backend:** Python (Regex, email.parser)
* **APIs:** AbuseIPDB, Google Gemini

## Local Installation
1. Clone the repository: 
   `git clone https://github.com/YOUR_USERNAME/email-threat-analyzer.git`
2. Create a virtual environment: 
   `python3 -m venv .venv`
3. Activate the environment: 
   `source .venv/bin/activate`
4. Install dependencies: 
   `pip install -r requirements.txt`
5. Create a `.env` file in the root directory and add your API keys:
   ```text∏
   ABUSEIPDB_API_KEY=your_key_here
   GEMINI_API_KEY=your_key_here