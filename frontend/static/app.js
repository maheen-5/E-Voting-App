let lastPayload = null;
const trace = document.getElementById('trace');
const values = document.getElementById('values');
const results = document.getElementById('results');
function small(x){ const s = String(x || ''); return s.length > 80 ? s.slice(0, 80) + '...' : s; }
function log(step, text){ const li = document.createElement('li'); li.innerHTML = `<strong>${step}</strong><br>${text}`; trace.appendChild(li); }
async function api(path, body, method='POST'){
  const opts = {method, headers:{'Content-Type':'application/json'}};
  if(body) opts.body = JSON.stringify(body);
  const res = await fetch(path, opts);
  const data = await res.json();
  if(!res.ok) throw new Error(data.error || 'Request failed');
  return data;
}
function showValues(obj){ values.textContent = JSON.stringify(obj, null, 2); }
async function refreshResults(){
  const data = await fetch('/api/results').then(r=>r.json());
  const rows = Object.entries(data.counts).map(([name,count])=>`<tr><td>${name}</td><td>${count}</td></tr>`).join('') || '<tr><td>No votes yet</td><td>0</td></tr>';
  results.innerHTML = `<p>Total anonymous votes: <strong>${data.total_votes}</strong></p><table><tr><th>Candidate</th><th>Votes</th></tr>${rows}</table>`;
}
async function runFlow(){
  trace.innerHTML = '';
  const voter_id = document.getElementById('voterId').value;
  const candidate = document.getElementById('candidate').value;
  try{
    const pk = await fetch('/api/public-key').then(r=>r.json());
    log('Step 1: Key Generation', `Authority serves public key (e, n). e = ${pk.public_key.exponent}`);
    const blinded = await api('/api/blind', {voter_id, candidate});
    log('Step 2: Voter Blinds Vote', `Voter creates m and m′. Sent to authority: m′ = ${small(blinded.blinded_message)}`);
    const signed = await api('/api/sign', {voter_id, blinded_message: blinded.blinded_message});
    log('Step 3: Authority Signs', `Authority signs blinded message only. s′ = ${small(signed.blind_signature)}`);
    const unblinded = await api('/api/unblind', {blind_signature: signed.blind_signature, blinding_factor: blinded.blinding_factor});
    log('Step 4: Voter Unblinds Locally', `Voter computes final signature s = ${small(unblinded.signature)}`);
    const verify = await api('/api/verify', {message: blinded.message, signature: unblinded.signature});
    log('Step 5: Verifier Checks Signature', `Signature valid: ${verify.valid}`);
    const cast = await api('/api/cast', {voter_id, candidate, message: blinded.message, signature: unblinded.signature});
    log('Step 6: Anonymous Vote Submission', cast.status + '. Voter identity is not stored in the vote ledger.');
    lastPayload = {voter_id, candidate, message: blinded.message, signature: unblinded.signature};
    showValues({public_key: pk.public_key, message: blinded.message, message_hash: blinded.message_hash, blinded_message_m_prime: blinded.blinded_message, blinding_factor_r_kept_private: blinded.blinding_factor, blind_signature_s_prime: signed.blind_signature, final_signature_s: unblinded.signature});
    await refreshResults();
  } catch(e){ log('Rejected', e.message); }
}
async function replay(){
  if(!lastPayload){ log('Replay Test', 'Run one successful vote first.'); return; }
  try{ await api('/api/cast', lastPayload); log('Replay Test', 'Unexpectedly accepted. Check backend replay logic.'); }
  catch(e){ log('Replay Test', e.message); }
}
async function resetDemo(){
  await api('/api/reset', {}); lastPayload = null; trace.innerHTML = ''; values.textContent = 'Run the flow to see m, m prime, s prime and s.'; await refreshResults();
}
document.getElementById('runFlowBtn').addEventListener('click', runFlow);
document.getElementById('replayBtn').addEventListener('click', replay);
document.getElementById('resetBtn').addEventListener('click', resetDemo);
refreshResults();
