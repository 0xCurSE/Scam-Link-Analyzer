# Advanced Scam Link Analyzer

**Advanced Scam Link Analyzer** is a powerful Python-based security tool designed to detect potential phishing sites, scam links, and malicious domains. It performs deep heuristic analysis on URLs to calculate a "Risk Score" and provides detailed insights into why a link might be dangerous.

> **Created by 0xCurSE**

## 🚀 Features

The tool uses a multi-layered approach to analyze links:

1.  **🔍 Redirect Following**: Automatically resolves shortened links (e.g., bit.ly) to reveal the true destination.
2.  **🔒 SSL/TLS Verification**: Checks not just for the presence of HTTPS but validates the actual SSL certificate against the server.
3.  **🚩 Suspicious Keyword Detection**: Scans for common phishing keywords (e.g., *login, verify, bank, bonus, inpost, olx*) in multiple languages.
4.  **🎲 Domain Entropy Analysis**: Uses Shannon entropy to detect algorithmically generated domain names (DGA) often used by botnets and scammers.
5.  **🌍 WHOIS & Domain Age**: Fetches real-time domain registration details.
    *   **New Domain Detection**: Warns if a domain is less than 30 days old (high correlation with fraud).
6.  **⚠️ Risky TLDs & IPs**: Flags strange Top-Level Domains (e.g., .xyz, .top, .ru) and raw IP addresses.
7.  **🎭 Homograph Attack Detection**: Identifies Punycode characters used to spoof legitimate domains (e.g., replacing 'a' with a Cyrillic character).
8.  **🐞 Obfuscation Checks**: Detects tricks like excessive subdomains or the use of `@` to hide credentials.

## 🛠️ Installation

### Prerequisites
*   Python 3.x
*   PIP (Python Package Installer)

### Dependencies
Install the required libraries:

```bash
pip install requests python-whois
```

## 💻 Usage

Run the script from your terminal:

```bash
python analyzer.py
```

1.  Enter the URL you want to analyze when prompted.
2.  The tool will print a **Risk Score** (0-10) and a detailed list of warnings.
3.  You will be asked if you want to perform a **Deep WHOIS Lookup**. Type `y` to see domain registration data (creation date, owner, etc.).

## 📊 Example Output

```text
[*] Starting deep analysis for: http://secure-login.bank-update.xyz ...

[!] Redirect detected: http://short.url -> https://secure-login.bank-update.xyz
[-] Suspicious keyword detected: 'secure'
[-] Suspicious keyword detected: 'login'
[-] Suspicious Top-Level Domain (TLD) detected.
[-] Domain is very new (< 30 days)! High Scam Risk.

----------------------------------------
Risk Score: 8/10 (Approximate)
----------------------------------------
[!!!] ALARM. High probability of SCAM / PHISHING.
```

## 📝 Disclaimer
This tool is for educational and defensive purposes only. It provides a heuristic assessment and is not a guarantee of safety. Always exercise caution when clicking links.

---
*Created by 0xCurSE.*
