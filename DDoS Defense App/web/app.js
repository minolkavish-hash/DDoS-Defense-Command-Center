const $ = (id) => document.getElementById(id);
let traffic = [];
let recording = false;
let capturing = false;
let packetFilters = {};

function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (char) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[char]));
}

async function api(url, options = {}) {
  const response = await fetch(url, options);
  const body = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(body.detail || `Request failed (${response.status})`);
  return body;
}

function drawChart() {
  const canvas = $('traffic-chart');
  const rect = canvas.getBoundingClientRect();
  const ratio = window.devicePixelRatio || 1;
  canvas.width = rect.width * ratio;
  canvas.height = rect.height * ratio;
  const context = canvas.getContext('2d');
  context.scale(ratio, ratio);
  const width = rect.width;
  const height = rect.height;
  context.clearRect(0, 0, width, height);
  context.strokeStyle = '#263247';
  context.lineWidth = 1;
  for (let row = 1; row < 5; row++) {
    const y = (height / 5) * row;
    context.beginPath(); context.moveTo(0, y); context.lineTo(width, y); context.stroke();
  }
  if (traffic.length < 2) return;
  const series = [
    { key: 'incoming_mbps', color: '#4fd1c5' },
    { key: 'outgoing_mbps', color: '#8b7cff' },
    { key: 'pps', color: '#f6ad55' }
  ];
  const max = Math.max(1, ...traffic.flatMap((point) => series.map((item) => Number(point[item.key]) || 0)));
  series.forEach((item) => {
    context.strokeStyle = item.color;
    context.lineWidth = 2;
    context.beginPath();
    traffic.forEach((point, index) => {
      const x = (index / (traffic.length - 1)) * width;
      const y = height - ((Number(point[item.key]) || 0) / max) * (height - 8) - 4;
      if (index === 0) context.moveTo(x, y); else context.lineTo(x, y);
    });
    context.stroke();
  });
}

function renderPackets(items) {
  $('packets').innerHTML = items.length ? items.slice(0, 30).map((packet) => {
    const ports = packet.source_port ? `${packet.source_port} → ${packet.destination_port}` : '—';
    const time = new Date(packet.timestamp).toLocaleTimeString();
    return `<tr><td>${esc(time)}</td><td>${esc(packet.source_ip)}</td><td>${esc(packet.destination_ip)}</td><td><b class="protocol">${esc(packet.protocol)}</b></td><td>${esc(ports)}</td><td>${esc(packet.size)}</td></tr>`;
  }).join('') : '<tr><td colspan="6" class="empty">No packets captured yet.</td></tr>';
}

function renderTalkers(items) {
  $('talkers').innerHTML = items.length ? items.map((item) =>
    `<div class="talker"><span>${esc(item.ip)}</span><b>${esc(item.packets)} packets</b></div>`
  ).join('') : '<p class="empty">No sources observed in the last sample.</p>';
}

function renderPredictions(items) {
  $('prediction-status').textContent = items.length
    ? `${items.length} live flow result${items.length === 1 ? '' : 's'}`
    : 'Waiting for complete flows…';
  $('predictions').innerHTML = items.length ? items.slice(0, 30).map((prediction) => {
    const time = new Date(prediction.timestamp).toLocaleTimeString();
    const top = prediction.top_predictions
      .map((item) => `${esc(item.label)} ${(item.probability * 100).toFixed(1)}%`)
      .join(', ');
    const rawDisplayedLabel = prediction.displayed_label || prediction.predicted_label;
    const displayedLabel = prediction.demonstration
      ? 'DDoS'
      : (String(rawDisplayedLabel).toLowerCase() === 'ddos' ? 'DDoS' : rawDisplayedLabel);
    const labelClass = prediction.is_attack ? 'prediction-attack' : 'prediction-benign';
    const demoTag = prediction.demonstration ? ' <small class="demo-label">Controlled simulation</small>' : '';
    const actualConfidence = prediction.actual_ml_confidence;
    const actual = prediction.actual_ml_label === 'Not evaluated'
      ? 'Not evaluated'
      : `${esc(prediction.actual_ml_label || prediction.predicted_label)} (${(((actualConfidence ?? prediction.confidence) * 100).toFixed(1))}%)`;
    return `<tr><td>${esc(time)}</td><td>${esc(prediction.source_ip)}</td><td>${esc(prediction.destination_ip)}</td><td>${esc(prediction.protocol)}</td><td>${esc(prediction.packets)} packets / ${esc(prediction.bytes)} B</td><td><b class="${labelClass}">${esc(displayedLabel)}</b>${demoTag}</td><td>${actual}</td><td>${(prediction.confidence * 100).toFixed(1)}%</td><td>${top}</td></tr>`;
  }).join('') : '<tr><td colspan="9" class="empty">No live flow predictions yet.</td></tr>';
}

function currentDisplayDemo() {
  try {
    const d = JSON.parse(localStorage.getItem('ddos-illustrative-display-v1') || 'null');
    if (!d || !d.running || !Number.isFinite(d.started)) return false;
    const elapsed = Date.now() - d.started;
    if (elapsed < 0 || elapsed >= (d.mode === 'sequence' ? 25000 : 30000)) return false;
    const mode = d.mode === 'sequence' ? Math.floor(elapsed / 5000) : Number(d.mode);
    return [1, 2, 3].includes(mode);
  } catch { return false; }
}

function renderDisplayDemo() {
  $('threat').textContent = 'HIGH';
  $('score').textContent = 'Illustrative score 100 / 100';
  $('threat-basis').textContent = 'Basis: controlled DDoS demonstration — NOT live detection';
  $('ddos-tag').hidden = false;
  $('demo-status').textContent = 'ACTIVE (display only)';
  $('prediction-status').textContent = 'Controlled simulation examples + live results';
  const rows = Array.from({length: 6}, (_, i) => `<tr><td>Demo</td><td>192.0.2.${i+1}</td><td>192.0.2.100</td><td>HTTP (example)</td><td>Illustrative flow</td><td><b class="prediction-attack">DDoS</b> <small class="demo-label">Controlled simulation</small></td><td>Not evaluated</td><td>—</td><td>Synthetic display only</td></tr>`).join('');
  $('predictions').insertAdjacentHTML('afterbegin', rows);
}

async function refresh() {
  const filterQuery = new URLSearchParams({ limit: '100', ...packetFilters }).toString();
  const [stats, history, packetData, model, predictionData] = await Promise.all([
    api('/api/stats'), api('/api/history'), api(`/api/packets?${filterQuery}`), api('/api/model'), api('/api/predictions?limit=30')
  ]);
  $('pps').textContent = stats.packets_per_second;
  $('rps').textContent = stats.requests_per_second;
  $('connections').textContent = stats.active_connections;
  $('blocked').textContent = stats.blocked_ip_count;
  $('threat').textContent = stats.threat_level;
  $('score').textContent = `Score ${stats.threat_score} / 100`;
  $('threat-basis').textContent = `Basis: ${stats.threat_basis}`;
  $('updated').textContent = stats.updated_at ? new Date(stats.updated_at).toLocaleTimeString() : '—';
  $('adapter').textContent = stats.adapter || 'All interfaces';
  $('packet-capture').textContent = stats.packet_capture;
  $('prediction-capture').textContent = stats.prediction_capture;
  $('firewall-log').textContent = stats.firewall_log;
  $('demo-status').textContent = stats.demonstration_active ? 'ACTIVE (DDoS)' : 'inactive';
  $('ddos-tag').hidden = !stats.demonstration_active;
  capturing = stats.packet_capture === 'running';
  $('capture-status').textContent = capturing ? 'Live sensor connected' : 'Capture unavailable';
  $('capture-dot').classList.toggle('offline', !capturing);
  $('capture-toggle').textContent = capturing ? 'Stop capture' : 'Start capture';
  $('model').textContent = model.loaded ? 'READY' : 'OFFLINE';
  $('model-detail').textContent = model.loaded ? `${model.features} features` : 'Unavailable';
  $('classes').textContent = model.loaded ? `${model.classes.length} classes` : 'Unavailable';
  $('model-message').textContent = model.loaded
    ? `Verified ${model.name} with ${model.features} features and ${model.classes.length} classes. Live telemetry is measured from this host; demo rows are separately labeled and not ML predictions.`
    : `Model unavailable: ${model.error || 'unknown error'}`;
  traffic = history.traffic || [];
  drawChart();
  renderPackets(packetData.packets || []);
  renderTalkers(stats.top_talkers || []);
  renderPredictions(predictionData.predictions || []);
  if (currentDisplayDemo()) renderDisplayDemo();
}

$('capture-toggle').addEventListener('click', async () => {
  await api(capturing ? '/api/capture/stop' : '/api/capture/start', { method: 'POST' });
  await refresh();
});
$('record-toggle').addEventListener('click', async () => {
  const result = await api(recording ? '/api/capture/record/stop' : '/api/capture/record/start', { method: 'POST' });
  recording = result.recording;
  $('record-toggle').textContent = recording ? 'Stop PCAP recording' : 'Record PCAP';
});
$('refresh-packets').addEventListener('click', () => refresh().catch((error) => alert(error.message)));
$('clear-filters').addEventListener('click', () => {
  $('source-filter').value = '';
  $('destination-filter').value = '';
  $('protocol-filter').value = '';
  packetFilters = {};
  refresh().catch((error) => alert(error.message));
});
['source-filter', 'destination-filter', 'protocol-filter'].forEach((id) => {
  $(id).addEventListener('change', () => {
    packetFilters = {
      source_ip: $('source-filter').value.trim(),
      destination_ip: $('destination-filter').value.trim(),
      protocol: $('protocol-filter').value
    };
    Object.keys(packetFilters).forEach((key) => {
      if (!packetFilters[key]) delete packetFilters[key];
    });
    refresh().catch((error) => alert(error.message));
  });
});
window.addEventListener('resize', drawChart);
window.addEventListener('storage', e => { if (e.key === 'ddos-illustrative-display-v1' || e.key === null) refresh().catch(console.error); });

refresh().catch((error) => {
  $('capture-status').textContent = error.message;
  $('capture-dot').classList.add('offline');
});
setInterval(() => refresh().catch((error) => {
  $('capture-status').textContent = error.message;
  $('capture-dot').classList.add('offline');
}), 2000);
