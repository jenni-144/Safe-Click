# SafeClick – Phishing & Scam Detection Portal

A responsive front-end student project built using HTML5, CSS3 and vanilla JavaScript.

## Files
- `index.html` – page structure and content
- `style.css` – responsive layout and visual styling
- `script.js` – URL parsing, heuristic checks, risk indicator and explanation

## Run the project
1. Extract the ZIP file.
2. Open the `SafeClick_Project` folder.
3. Double-click `index.html`, or open the folder in VS Code and use Live Server.

No installation or backend is required.

## Main features
- URL input and basic validation
- Checks for common warning signs: HTTP, IP-address hosts, punycode, unusually long hostnames, many subdomains, URL credentials, multiple hyphens, suspicious words and unusual ports
- A 0–100 heuristic risk indicator
- Plain-language explanations for each detected signal
- Actionable safety recommendations
- Responsive interface and example URLs

## Important limitation
This is an educational demonstration, not a real-time phishing detection service. It does not visit the URL, inspect website content, query threat-intelligence databases, or confirm whether a website is malicious. A low score does not mean a URL is safe. Do not enter passwords, OTPs or payment details based only on this tool.

## Suggested future improvements
- Connect a trusted URL reputation API through a secure backend (never expose API keys in browser JavaScript).
- Add user accounts and scan history with consent.
- Add a report submission workflow and administrator dashboard.
- Add tests for URL parsing and each heuristic.
