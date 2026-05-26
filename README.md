# Thiranx Mini Vulnerability Scanner

Simple demo scanner (Node.js + Express) with a small web UI.

Features:
- Simple TCP port scan (connect attempt)
- Basic HTTP header inspection (Server header, HSTS, X-Powered-By)
- Flags some common risky services (Telnet, FTP, open database ports)
- Simple JSON report download

Usage:

1. Install dependencies:

```
npm install
```

2. Run the server:

```
npm start
```

3. Open `http://localhost:3000` in your browser and scan a host.

Notes & limitations:
- Browser UI calls the local server which performs the scans. Running this tool against systems you do not own or have authorization to test may be illegal. Use responsibly.
- This is a minimal demo and not a replacement for a full scanner like nmap or professional tools.
- The scanner attempts simple TCP connects and HTTP HEAD requests; some networks may block probes.

To share the project: initialize a git repo, commit, and push to GitHub.

Example commands:

```
git init
git add .
git commit -m "Add mini scanner"
gh repo create YOURNAME/thiranx-scanner --public --source=. --remote=origin --push
```
