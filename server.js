const express = require('express');
const net = require('net');
const fetch = require('node-fetch');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

function parsePorts(input) {
  if (!input) return [21,22,23,25,80,443,3306,3389,8080];
  input = input.toString();
  const parts = input.split(',').map(p => p.trim());
  const out = new Set();
  for (const p of parts) {
    if (p.includes('-')) {
      const [a,b] = p.split('-').map(Number);
      for (let i=a;i<=b;i++) out.add(i);
    } else {
      const n = Number(p);
      if (!Number.isNaN(n)) out.add(n);
    }
  }
  return Array.from(out).slice(0,500);
}

function scanPort(host, port, timeout=2000) {
  return new Promise((resolve) => {
    const socket = new net.Socket();
    let status = { port, open: false };
    socket.setTimeout(timeout);
    socket.once('connect', () => {
      status.open = true;
      socket.destroy();
    });
    socket.on('timeout', () => socket.destroy());
    socket.on('error', () => {});
    socket.on('close', () => resolve(status));
    socket.connect(port, host);
  });
}

async function fetchHeaders(host, port) {
  const protocol = (port==443) ? 'https' : 'http';
  const url = `${protocol}://${host}${(port && port!==80 && port!==443)? `:${port}` : ''}`;
  try {
    const res = await fetch(url, { method: 'HEAD', redirect: 'manual', timeout: 4000 });
    const headers = {};
    res.headers.forEach((v,k) => headers[k] = v);
    return { url, status: res.status, headers };
  } catch (e) {
    return null;
  }
}

function analyzeServerHeader(serverHeader) {
  if (!serverHeader) return null;
  const s = serverHeader.toLowerCase();
  const issues = [];
  if (s.includes('apache/2.2') || s.includes('apache/2.0')) issues.push('Old Apache version (2.0/2.2) - consider upgrade');
  if (s.includes('nginx/1.14') || s.includes('nginx/1.10')) issues.push('Old Nginx version - may be outdated');
  if (s.match(/openssl|openresty/)) issues.push('Server uses OpenSSL/OpenResty - check versions');
  return issues;
}

app.post('/api/scan', async (req, res) => {
  const { target, ports } = req.body || {};
  if (!target) return res.status(400).json({ error: 'target required' });
  const portList = parsePorts(ports);
  const results = [];
  for (const p of portList) {
    const r = await scanPort(target, p, 2000);
    results.push(r);
  }

  const openPorts = results.filter(r => r.open).map(r => r.port);
  const services = [];
  for (const p of openPorts) {
    const headers = await fetchHeaders(target, p);
    const serverHeader = headers && headers.headers ? headers.headers['server'] : null;
    const serviceInfo = { port: p, banner: serverHeader || null, http: headers };
    const issues = [];
    if (p === 23) issues.push('Telnet open (plain-text). Risky.');
    if (p === 21) issues.push('FTP open (may allow anonymous access).');
    if (p === 3306) issues.push('MySQL port open - database exposed to network.');
    const outdated = analyzeServerHeader(serverHeader);
    if (outdated) issues.push(...outdated);
    if (headers && headers.headers) {
      const h = headers.headers;
      if (!h['strict-transport-security'] && p===443) issues.push('Missing HSTS header on HTTPS');
      if (h['x-powered-by'] && h['x-powered-by'].toLowerCase().includes('php')) issues.push('X-Powered-By reveals backend technology');
    }
    serviceInfo.issues = issues;
    services.push(serviceInfo);
  }

  const report = {
    target,
    scannedPorts: portList.length,
    openPorts,
    services,
    timestamp: new Date().toISOString()
  };

  res.json({ report });
});

const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Scanner running at http://localhost:${port}`));
