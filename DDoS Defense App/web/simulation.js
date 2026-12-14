// Illustrative display only. Shared browser storage, not live sensor state.
(() => {
  const byId = id => document.getElementById(id);
  if (!byId('simulation-status')) return;
  const key = 'ddos-illustrative-display-v1';
  const scenarios = [
    ['Normal activity',20,'Illustrative baseline: legitimate service demand.'],
    ['Volumetric DDoS scenario',90,'Illustration: available network capacity becomes constrained.'],
    ['Protocol-layer DoS scenario',80,'Illustration: connection-processing resources become constrained.'],
    ['Application-layer DoS scenario',85,'Illustration: application resources become constrained.'],
    ['Recovery',25,'Illustration: resource pressure returns toward baseline.']
  ];
  const start = byId('simulation-start'), stop = byId('simulation-stop'), select = byId('simulation-select');
  const set = (id, value) => { byId(id).textContent = value; };
  function render() {
    let state;
    try { state = JSON.parse(localStorage.getItem(key) || 'null'); }
    catch { set('simulation-status','Browser storage unavailable'); if(start) start.disabled=true; return; }
    const elapsed = state ? Math.max(0, Date.now()-state.started) : 0;
    const valid = state && Number.isFinite(state.started) && (state.mode === 'sequence' || /^[0-4]$/.test(state.mode));
    const duration = valid && state.mode === 'sequence' ? 25000 : 30000;
    const active = Boolean(valid && state.running && elapsed < duration);
    if(start) { start.disabled=active; stop.disabled=!active; select.disabled=active; }
    set('simulation-status', active ? 'Active — illustrative only' : valid && state.running ? 'Completed' : 'Inactive');
    const item = active ? scenarios[state.mode === 'sequence' ? Math.floor(elapsed/5000) : Number(state.mode)] : null;
    set('simulation-scenario', item ? item[0] : '—');
    set('simulation-pressure', item ? `${item[1]}% (illustrative)` : '—');
    byId('simulation-meter').value = item ? item[1] : 0;
    set('simulation-description', item ? item[2] : 'Use the separate simulator page to start an illustrative scenario.');
  }
  function save(state) {
    try { localStorage.setItem(key, JSON.stringify(state)); render(); }
    catch { set('simulation-status','Browser storage unavailable'); }
  }
  if(start) {
    start.addEventListener('click', () => save({running:true, mode:select.value, started:Date.now()}));
    stop.addEventListener('click', () => save({running:false, mode:select.value, started:Date.now()}));
  }
  window.addEventListener('storage', e => { if(e.key === key || e.key === null) render(); });
  window.addEventListener('pageshow', render);
  setInterval(render, 250);
  render();
})();

// Offline inference only; independent of illustrative and live telemetry panels.
(() => {
  const byId = id => document.getElementById(id);
  const button = byId('model-test-run');
  if (!button) return;
  const set = (id, value) => { byId(id).textContent = value; };
  button.addEventListener('click', async () => {
    button.disabled = true;
    set('model-test-status', 'Running…');
    for (const id of ['model-test-label', 'model-test-confidence', 'model-test-features', 'model-test-time', 'model-test-top-1', 'model-test-top-2', 'model-test-top-3', 'model-test-bench-runs', 'model-test-bench-avg', 'model-test-bench-min', 'model-test-bench-max', 'model-test-bench-consistent']) set(id, '—');
    set('model-test-message', '');
    try {
      const response = await fetch('/api/model-test', {method: 'POST', headers: {'Accept': 'application/json'}});
      const result = await response.json();
      if (!response.ok) throw new Error(typeof result.detail === 'string' ? result.detail : `HTTP ${response.status}`);
      if (result.status !== 'completed' || result.test_type !== 'synthetic_model_test' || result.network_traffic_generated !== false || !Number.isFinite(result.confidence)) throw new Error('Unexpected model test response.');
      set('model-test-label', String(result.prediction));
      set('model-test-confidence', `${result.confidence.toFixed(2)}%`);
      set('model-test-features', String(result.features));
      set('model-test-time', Number.isFinite(result.processing_time_ms)
        ? `${result.processing_time_ms.toFixed(3)} ms` : 'Not available');
      const top = Array.isArray(result.top_predictions) ? result.top_predictions : [];
      for (let i = 0; i < 3; i++) {
        const item = top[i];
        set(`model-test-top-${i + 1}`, item && Number.isFinite(item.confidence)
          ? `${String(item.label)} — ${item.confidence.toFixed(2)}%` : 'Not available');
      }

      set('model-test-bench-runs', Number.isInteger(result.benchmark_runs) ? String(result.benchmark_runs) : 'Not available');
      const ms = value => Number.isFinite(value) ? `${value.toFixed(3)} ms` : 'Not available';
      set('model-test-bench-avg', ms(result.average_processing_time_ms));
      set('model-test-bench-min', ms(result.min_processing_time_ms));
      set('model-test-bench-max', ms(result.max_processing_time_ms));
      set('model-test-bench-consistent', typeof result.prediction_consistent === 'boolean' ? (result.prediction_consistent ? 'Yes' : 'No') : 'Not available');
      set('model-test-status', 'Completed');
      set('model-test-message', 'Repeated identical synthetic input; processing benchmark only, not detection accuracy or live attack evidence.');
    } catch (error) {
      set('model-test-status', 'Failed');
      set('model-test-message', `Model test error: ${error.message}`);
    } finally {
      button.disabled = false;
    }
  });
})();
