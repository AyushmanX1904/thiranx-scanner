const outEl = document.getElementById('out');
const scanBtn = document.getElementById('scan');
const downloadBtn = document.getElementById('download');
let lastReport = null;

scanBtn.onclick = async () => {
  const target = document.getElementById('target').value.trim();
  const ports = document.getElementById('ports').value.trim();
  if (!target) return alert('Enter a target');
  outEl.textContent = 'Scanning... (this may take some seconds)';
  try {
    const res = await fetch('/api/scan', {
      method: 'POST', headers: {'content-type':'application/json'},
      body: JSON.stringify({ target, ports })
    });
    const data = await res.json();
    lastReport = data.report;
    outEl.textContent = JSON.stringify(lastReport, null, 2);
    downloadBtn.disabled = false;
  } catch (e) {
    outEl.textContent = 'Error: ' + e.message;
  }
};

downloadBtn.onclick = () => {
  if (!lastReport) return;
  const blob = new Blob([JSON.stringify(lastReport, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = `report-${lastReport.target}-${Date.now()}.json`;
  a.click();
  URL.revokeObjectURL(url);
};
