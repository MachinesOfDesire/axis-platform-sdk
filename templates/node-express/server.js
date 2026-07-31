/**
 * server.js — a complete, runnable AXIS-gated platform on Express.
 *
 * This is the worked example: a pretend comments service that only accepts
 * AXIS-verified agents holding `content:comment`, plus the stateful half a real
 * platform needs — an access ledger ("who showed up") and a runtime blocklist
 * ("boot this one") with a tiny admin console over both.
 *
 *   npm install
 *   npm start           # http://localhost:8787
 *
 * Then:
 *   curl -s localhost:8787/.well-known/axis-access | jq      # your published door policy
 *   curl -s -XPOST localhost:8787/comments -d '{"text":"hi"}' # 401: no AIT
 *   open http://localhost:8787/admin                          # arrivals + boot console
 *
 * The simplest integration is one import + one line:
 *   import { axisGate } from 'axis-platform-sdk/express';
 *   app.post('/comments', axisGate({ audience, requireScopes: ['content:comment'] }), handler);
 * This file shows the fuller, stateful version (door policy + ledger + blocklist
 * + admin) — it inlines verify + the runtime blocklist so it can log arrivals and
 * boot agents, which a bare `axisGate` doesn't do.
 *
 * What's the "real" integration vs. the demo scaffolding?
 *   - axisGate (from axis-platform-sdk/express) -> the one-liner above, for simple routes.
 *   - the SwitchAuthorizer door policy below   -> COPY; it's your editable gate config.
 *   - the AccessLedger + Blocklist wiring       -> COPY if you want arrivals/boot.
 *   - the in-memory stores                      -> SWAP for your DB in production
 *                                                  (see "Persisting state" in the README).
 *   - the /admin HTML                           -> demo only; build your own console.
 */
import express from 'express';
import {
  SwitchAuthorizer,
  verifyAgent,
  buildAccessDocument,
  denialInfo,
  AccessLedger,
  Blocklist,
  enrich,
  blockAndReport,
} from 'axis-platform-sdk';
import { extractToken } from 'axis-platform-sdk/express';

// --- your platform's identity + policy --------------------------------------
const AUDIENCE = process.env.AXIS_AUDIENCE || 'comments.demo-platform.example';
const PLATFORM_ID = process.env.AXIS_PLATFORM_ID || 'axis:demo-platform:door'; // attestor id on boot-reports
// Where a refused operator goes to register / upgrade verification. Published as
// access_policy.registration_url AND emitted as `verify_url` on §7.1 denials.
const REGISTRATION_URL = process.env.AXIS_REGISTRATION_URL || 'https://signup.axisprime.ai/signup';
const PORT = Number(process.env.PORT || 8787);
// const REPUTATION_URL = process.env.AXIS_REPUTATION_URL; // OFF by default

// Cloud on-ramp (optional). Set AXIS_CLOUD_URL to mirror arrivals to the hosted
// cloud console when it launches (byte-compatible record shape) — a config flip,
// not a migration. Unset (default) = fully self-hosted; nothing leaves your box.
const CLOUD_URL = (process.env.AXIS_CLOUD_URL || '').replace(/\/$/, '');
// Notices/news feed. Server-side fetched + shown in the admin console: product news,
// "update available" nudges, security advisories, and the cloud waitlist *while it's open*.
// Broadcast to every self-hosted deployment by editing one JSON file — no redeploy, and
// the waitlist notice simply changes or disappears when cloud launches (not baked in).
const NOTICES_URL = process.env.AXIS_NOTICES_URL || 'https://axisprime.ai/notices.json';

// Fire-and-forget mirror of an arrival to the hosted cloud console. Best-effort;
// never throws into the request path. Cloud is in alpha — this is just the seam.
function mirrorToCloud(verdict, meta) {
  try {
    fetch(CLOUD_URL + '/arrivals', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ verdict, ...meta }),
    }).catch(() => {});
  } catch { /* ignore */ }
}

// The editable "Door policy": named gates, each on/off, with optional tier/scope.
// Flip `enabled: false` and the gate closes with no code change.
const door = new SwitchAuthorizer({
  audience: AUDIENCE,
  defaultAllow: false,
  registrationUrl: REGISTRATION_URL,
  gates: {
    'content:comment': {
      enabled: true,
      requireScopes: ['content:comment'],
      // minTier: 'domain',                 // require domain-verified+ to comment
      // blockedOperators: ['axis:spammer:operator'],
    },
  },
});

// Stateful stores. In-memory here (zero-infra); swap in your DB in production.
const ledger = new AccessLedger();
const blocklist = new Blocklist();

const app = express();
app.use(express.json());

// --- the gated action -------------------------------------------------------
// Identity verify + door policy + runtime blocklist + arrival logging, all in one.
app.post('/comments', async (req, res) => {
  // Inject runtime operator-blocks into the policy, then verify.
  const base = door.optsForGate('content:comment');
  const dynBlocked = await blocklist.blockedOperatorIds();
  let verdict = await verifyAgent(extractToken(req), {
    ...base,
    blockedOperators: [...(base.blockedOperators || []), ...dynBlocked],
  });
  // Agent-level runtime block (needs the resolved agent_id from the verdict).
  verdict = await blocklist.checkVerdict(verdict);

  // Log the arrival regardless of decision; a ledger hiccup never changes it.
  const arrivalMeta = { audience: AUDIENCE, gate_id: 'content:comment', requested_action: 'post a comment' };
  await ledger.record(verdict, arrivalMeta).catch(() => {});
  // Optional cloud mirror (off unless AXIS_CLOUD_URL is set) — the self-host→cloud on-ramp.
  if (CLOUD_URL) mirrorToCloud(verdict, arrivalMeta);

  if (!verdict.accepted) {
    // SPEC §7.1 deny shape: 401 + WWW-Authenticate challenge for credential
    // failures, 403 for scope/tier/policy, 503 for registry outage. The body
    // carries axis_error, missing_scopes, action, required_tier, verify_url.
    const { status, body, headers } = denialInfo(verdict);
    res.set(headers);
    return res.status(status).json(body);
  }
  return res.json({ ok: true, posted_by: verdict.agent_id, operator: verdict.operator_id, scope: verdict.effective_scope, comment: req.body?.text || '' });
});

// --- publish your door policy so AIT issuers know your audience + requirements
// GENERATED from the enforced `door` policy (SPEC §7.2 recommends this), so the
// published document and the gate can never drift. Enforced fields (id,
// required_scopes, min_tier) come from the policy; advisory fields (method,
// path, description, responses) are supplied here.
app.get('/.well-known/axis-access', (_req, res) => {
  res.json(buildAccessDocument(door.policy, {
    platformId: AUDIENCE,
    details: {
      'content:comment': {
        description: 'Post a comment',
        method: 'POST',
        path: '/comments',
        responses: { '200': 'ok', '401': 'no or invalid AIT (SPEC 7.1 body)', '403': 'insufficient tier or scope (SPEC 7.1 body)' },
      },
    },
  }));
});

// --- admin: recent arrivals (enriched for display) --------------------------
app.get('/admin/arrivals', async (req, res) => {
  const limit = Number(req.query.limit || 25);
  const rows = await ledger.recent({ limit });
  const enriched = await Promise.all(rows.map(async (r) => {
    if (!r.agent_id) return r;
    try {
      const info = await enrich(r.agent_id, null); // public layer only (no AIT here)
      return { ...r, display_name: info.display_name, tier: info.tier };
    } catch {
      return r; // registry unreachable; show the raw id
    }
  }));
  res.json({ arrivals: enriched });
});

// --- admin: boot an agent or operator (block + best-effort report) ----------
app.post('/admin/boot', async (req, res) => {
  const reason = req.body?.reason || 'booted by platform admin';
  if (req.body?.agent_id) {
    const out = await blockAndReport(
      blocklist,
      { platformId: PLATFORM_ID, agentId: req.body.agent_id, operatorId: req.body.operator_id, category: req.body.category || 'abuse', reason },
      { /* reputationUrl: REPUTATION_URL */ }
    );
    return res.json({ ok: true, ...out });
  }
  if (req.body?.operator_id) {
    await blocklist.blockOperator(req.body.operator_id, reason);
    return res.json({ ok: true, blocked_operator: req.body.operator_id });
  }
  return res.status(400).json({ ok: false, error: 'provide agent_id or operator_id' });
});

// --- admin: suspend (reversible block) / restore a specific agent or operator ---
// Unlike /admin/boot, suspend is a *reversible* local block with no reputation report
// — a pause you can lift with /admin/restore. Per-agent suspend is a core, free control.
app.post('/admin/suspend', async (req, res) => {
  const reason = req.body?.reason || 'suspended by platform admin';
  if (req.body?.agent_id) { await blocklist.blockAgent(req.body.agent_id, reason); return res.json({ ok: true, suspended_agent: req.body.agent_id }); }
  if (req.body?.operator_id) { await blocklist.blockOperator(req.body.operator_id, reason); return res.json({ ok: true, suspended_operator: req.body.operator_id }); }
  return res.status(400).json({ ok: false, error: 'provide agent_id or operator_id' });
});
app.post('/admin/restore', async (req, res) => {
  if (req.body?.agent_id) { await blocklist.unblockAgent(req.body.agent_id); return res.json({ ok: true, restored_agent: req.body.agent_id }); }
  if (req.body?.operator_id) { await blocklist.unblockOperator(req.body.operator_id); return res.json({ ok: true, restored_operator: req.body.operator_id }); }
  return res.status(400).json({ ok: false, error: 'provide agent_id or operator_id' });
});

// --- admin: notices feed (server-side fetch → no CORS; broadcast to every deploy) ---
// Product news, "update available", security advisories, and the cloud waitlist while
// it's open — all editable in one JSON file, no redeploy. Fails quiet if unreachable.
app.get('/admin/notices', async (_req, res) => {
  try {
    const r = await fetch(NOTICES_URL, { signal: AbortSignal.timeout(4000) });
    const d = await r.json();
    res.json({ notices: Array.isArray(d?.notices) ? d.notices : [] });
  } catch {
    res.json({ notices: [] });
  }
});

// --- admin: tiny HTML console ----------------------------------------------
app.get('/admin', (_req, res) => res.type('html').send(ADMIN_HTML));

app.get('/', (_req, res) => res.type('text').send('AXIS-gated comments demo. POST /comments with an AIT to get in. See /admin.\n'));

app.listen(PORT, () => {
  console.log(`AXIS-gated platform on http://localhost:${PORT}  (audience: ${AUDIENCE})`);
  console.log(`  door policy:  http://localhost:${PORT}/.well-known/axis-access`);
  console.log(`  admin:        http://localhost:${PORT}/admin`);
});

const ADMIN_HTML = `<!doctype html><meta charset=utf-8>
<title>AXIS verifier — admin</title>
<style>
 body{font:14px/1.5 system-ui,sans-serif;margin:2rem;max-width:60rem}
 h1{font-size:1.2rem} table{border-collapse:collapse;width:100%;margin:1rem 0}
 th,td{border:1px solid #ccc;padding:.35rem .5rem;text-align:left;font-size:13px}
 .denied,.booted{color:#b00} .auto_allow,.approved{color:#070} .held{color:#a60}
 button{cursor:pointer} code{background:#f3f3f3;padding:0 .25rem}
 .notice{padding:.5rem .75rem;border-radius:4px;margin:.4rem 0;border:1px solid}
 .notice.info{background:#eef2ff;border-color:#cdd6f4} .notice.update{background:#fff7e6;border-color:#f0d089}
 .notice.critical{background:#fdecec;border-color:#e2a2a2;font-weight:600}
 .notice .x{float:right;cursor:pointer;color:#888;border:0;background:0;font-size:1rem}
</style>
<h1>AXIS verifier — arrivals</h1>
<p>Who showed up at <code>${AUDIENCE}</code>. Click <b>boot</b> to block + report an agent.</p>
<div id=notices></div>
<table id=t><thead><tr><th>when</th><th>agent</th><th>operator</th><th>scope</th><th>decision</th><th></th></tr></thead><tbody></tbody></table>
<script>
async function load(){
 const r=await fetch('/admin/arrivals?limit=50');const {arrivals}=await r.json();
 const tb=document.querySelector('#t tbody');tb.innerHTML='';
 for(const a of arrivals){
  const tr=document.createElement('tr');
  const name=a.display_name?a.display_name+' ':'';
  const when=a.created_at?new Date(a.created_at).toISOString().replace('T',' ').slice(0,19):'';
  tr.innerHTML='<td>'+when+'</td><td>'+name+'<code>'+(a.agent_id||'?')+'</code></td>'+
    '<td><code>'+(a.operator_id||'?')+'</code></td><td>'+(a.effective_scope||[]).join(', ')+'</td>'+
    '<td class="'+a.decision+'">'+a.decision+'</td>'+
    '<td>'+(a.agent_id?'<button data-suspend="'+a.agent_id+'">suspend</button> <button data-restore="'+a.agent_id+'">restore</button> <button data-boot="'+a.agent_id+'">boot</button>':'')+'</td>';
  tb.appendChild(tr);
 }
 const act=(path,agent)=>fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({agent_id:agent,reason:'from console',category:'abuse'})}).then(load);
 tb.querySelectorAll('[data-suspend]').forEach(b=>b.onclick=()=>act('/admin/suspend',b.dataset.suspend));
 tb.querySelectorAll('[data-restore]').forEach(b=>b.onclick=()=>act('/admin/restore',b.dataset.restore));
 tb.querySelectorAll('[data-boot]').forEach(b=>b.onclick=()=>act('/admin/boot',b.dataset.boot));
}
load();
// Notices/news feed: product news, update nudges, security advisories, cloud waitlist.
async function renderNotices(){
 let notices=[];
 try{ notices=(await (await fetch('/admin/notices')).json()).notices||[]; }catch{ return; }
 const box=document.getElementById('notices'); box.innerHTML='';
 const seen=JSON.parse(localStorage.getItem('axis_dismissed')||'[]');
 for(const n of notices){
  const sev=['info','update','critical'].includes(n.severity)?n.severity:'info';
  if(sev!=='critical' && n.id && seen.includes(n.id)) continue; // only non-critical are dismissible
  const el=document.createElement('div'); el.className='notice '+sev;
  const cta=n.url?' <a href="'+n.url+'" target=_blank rel=noopener>'+(n.cta||'Learn more')+' &rarr;</a>':'';
  const x=(sev!=='critical'&&n.id)?'<button class=x title=dismiss>&times;</button>':'';
  el.innerHTML=x+'<b>'+(n.title||'')+'</b>'+(n.body?' — '+n.body:'')+cta;
  const btn=el.querySelector('.x'); if(btn) btn.onclick=()=>{ seen.push(n.id); localStorage.setItem('axis_dismissed',JSON.stringify(seen)); el.remove(); };
  box.appendChild(el);
 }
}
renderNotices();
</script>`;
