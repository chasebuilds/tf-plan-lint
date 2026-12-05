"""Self-contained frosted-glass HTML report (no external fonts, scripts or images)."""

from __future__ import annotations

import json

from .audit import Report
from .model import RULES


def _payload(report: Report) -> str:
    data = report.to_dict()
    data["rules"] = {r.id: {"title": r.title, "explanation": r.explanation, "fix": r.fix} for r in RULES.values()}
    text = json.dumps(data, separators=(",", ":"))
    return text.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def to_html(report: Report) -> str:
    return _TEMPLATE.replace("/*PAYLOAD*/", _payload(report))


_TEMPLATE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Plan Audit Report</title>
<style>
:root {
  --wall: #cdb9a3; --wall-2: #e9ddcf; --wood: #6b4a33; --wood-2: #8a6447; --floor: #b89a80; --glow: #fff6e6; --leaf: #6f7f52; --sofa-1: #4a3a30; --sofa-2: #2c221c;
  --ink: #2a2019; --ink-2: rgba(42, 32, 25, .66); --ink-3: rgba(42, 32, 25, .42);
  --glass: rgba(255, 250, 244, .20); --glass-edge: rgba(255, 255, 255, .55); --card: rgba(255, 252, 248, .52); --card-hi: rgba(255, 255, 255, .78); --solidcard: rgba(255, 252, 248, .86);
  --shadow: rgba(70, 40, 20, .22);
  --me: #e2583a; --good: #1f8a66; --good-bg: rgba(31, 154, 114, .14); --bad: #b83e27; --bad-bg: rgba(226, 88, 58, .14); --warn: #94590b; --warn-bg: rgba(200, 130, 20, .15);
  --crit: #9e2a1b; --crit-bg: rgba(158, 42, 27, .16); --info: #4b5d73; --info-bg: rgba(75, 93, 115, .14);
  --solid: #2a2019; --solid-fg: #fbf5ee; --orb-hi: #fff; --orb-lo: #3f6532;
  --f-ui: "Onest", "Segoe UI", system-ui, -apple-system, sans-serif; --f-num: "Geist Mono", ui-monospace, "Cascadia Mono", Consolas, monospace;
  --r-lg: 28px; --r-md: 18px; --r-pill: 999px;
}
@media (prefers-color-scheme: dark) { :root:not([data-theme="light"]) {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff9a85; --crit-bg: rgba(255, 90, 60, .22); --info: #aebfd4; --info-bg: rgba(174, 191, 212, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark } }
:root[data-theme="dark"] {
  --wall: #2a1f19; --wall-2: #3b2c22; --wood: #1d140e; --wood-2: #33241a; --floor: #241a14; --glow: #ffb867; --leaf: #2f3a24;
  --ink: #f6ece2; --ink-2: rgba(246, 236, 226, .70); --ink-3: rgba(246, 236, 226, .42);
  --glass: rgba(34, 24, 18, .32); --glass-edge: rgba(255, 255, 255, .14); --card: rgba(48, 36, 28, .55); --card-hi: rgba(70, 54, 42, .75); --solidcard: rgba(40, 30, 23, .90);
  --shadow: rgba(0, 0, 0, .45); --me: #ff7a55; --good: #4fd1a1; --good-bg: rgba(79, 209, 161, .14); --bad: #ff8a6a; --bad-bg: rgba(255, 122, 85, .16); --warn: #f0b45a; --warn-bg: rgba(240, 180, 90, .15);
  --crit: #ff9a85; --crit-bg: rgba(255, 90, 60, .22); --info: #aebfd4; --info-bg: rgba(174, 191, 212, .14);
  --solid: #f6ece2; --solid-fg: #2a2019; color-scheme: dark }

* { box-sizing: border-box }
html, body { min-height: 100%; margin: 0 }
body { background: var(--wall); color: var(--ink); font-family: var(--f-ui); font-size: 14px; line-height: 1.5; -webkit-font-smoothing: antialiased }
.num, code { font-family: var(--f-num); font-variant-numeric: tabular-nums; letter-spacing: -.02em }
code { font-size: 12.5px; overflow-wrap: anywhere }

.room { position: fixed; inset: 0; z-index: 0; overflow: hidden;
  background: radial-gradient(60% 50% at 78% 18%, var(--glow), transparent 70%), linear-gradient(180deg, var(--wall-2) 0%, var(--wall) 62%, var(--floor) 62.2%, var(--floor) 100%) }
.room i { position: absolute; display: block }
.room .panel { left: 0; top: 0; width: 13%; height: 70%; background: repeating-linear-gradient(90deg, var(--wood) 0 18px, var(--wood-2) 18px 22px) }
.room .shelf { right: 6%; top: 8%; width: 30%; height: 46%; border-radius: 6px; background: linear-gradient(180deg, var(--wood-2), var(--wood)); box-shadow: inset 0 -14px 0 rgba(0,0,0,.18) }
/* Subject object: a terminal on the shelf scrolling a plan diff (+ create, ~ update, - destroy) */
.room .screen { right: 9%; top: 11%; width: 24%; height: 34%; border-radius: 8px; background: #1b1411; box-shadow: inset 0 0 0 6px #3a2c22, 0 10px 30px rgba(0,0,0,.25) }
.room .screen::before { content: ""; position: absolute; inset: 16% 10%; opacity: .9;
  background:
    linear-gradient(90deg, #4fd1a1 0 44%, transparent 44%) 0 0 / 100% 9px no-repeat,
    linear-gradient(90deg, #f0b45a 0 62%, transparent 62%) 0 22px / 100% 9px no-repeat,
    linear-gradient(90deg, #ff7a55 0 36%, transparent 36%) 0 44px / 100% 9px no-repeat,
    linear-gradient(90deg, rgba(255,255,255,.35) 0 54%, transparent 54%) 0 66px / 100% 9px no-repeat,
    linear-gradient(90deg, #4fd1a1 0 28%, transparent 28%) 0 88px / 100% 9px no-repeat }
.room .sofa { left: -4%; bottom: 8%; width: 34%; height: 22%; border-radius: 40px 40px 12px 12px; background: linear-gradient(180deg, var(--sofa-1), var(--sofa-2)) }
.room .lamp { left: 26%; top: 18%; width: 160px; height: 160px; border-radius: 50%; background: radial-gradient(circle, var(--glow) 0%, transparent 65%) }
.room .plant { right: 2%; bottom: 14%; width: 120px; height: 240px; border-radius: 60px 60px 20px 20px; background: radial-gradient(ellipse at 50% 30%, var(--leaf), transparent 70%) }
.room .table { left: 40%; bottom: 4%; width: 26%; height: 9%; border-radius: 50%; background: radial-gradient(ellipse, var(--wood-2), var(--wood) 70%, transparent 72%) }

.glass { background: var(--glass); -webkit-backdrop-filter: blur(26px) saturate(150%); backdrop-filter: blur(26px) saturate(150%);
  border: 1px solid var(--glass-edge); box-shadow: inset 0 1px 0 var(--glass-edge), 0 24px 60px -20px var(--shadow) }
.card { background: var(--card); border: 1px solid var(--glass-edge); border-radius: var(--r-md); box-shadow: inset 0 1px 0 var(--glass-edge);
  transition: transform .25s cubic-bezier(.2,.8,.2,1), background .25s }
.card.lift:hover { transform: translateY(-4px); background: var(--card-hi) }
.card.solid-read { background: var(--solidcard) }

.app { position: relative; z-index: 1; max-width: 1180px; margin: 0 auto; display: flex; flex-direction: column; gap: 14px;
  padding-block: 18px 110px; padding-left: max(16px, env(safe-area-inset-left, 0px)); padding-right: max(16px, env(safe-area-inset-right, 0px)) }
.bar { display: flex; align-items: center; gap: 12px; padding: 7px 8px; border-radius: var(--r-pill) }
.who { display: flex; align-items: center; gap: 10px; font-weight: 600; font-size: 13px; white-space: nowrap }
.who b { width: 30px; height: 30px; border-radius: 50%; display: grid; place-items: center; background: var(--solid); color: var(--solid-fg); font-size: 10.5px; letter-spacing: .02em }
.mid { flex: 1; min-width: 0; display: flex; align-items: center; gap: 8px; max-width: 440px; margin: 0 auto; padding: 7px 14px; border-radius: var(--r-pill); background: var(--card); font-size: 13px; color: var(--ink-2); overflow: hidden; white-space: nowrap; text-overflow: ellipsis }
.mid .orb { flex: none; width: 14px; height: 14px; border-radius: 50%; background: radial-gradient(circle at 35% 35%, var(--orb-hi), var(--me) 55%, var(--orb-lo)) }
.chip { font-size: 12px; padding: 6px 12px; border-radius: var(--r-pill); background: var(--card); white-space: nowrap; color: var(--ink-2) }
.theme { flex: none; width: 34px; height: 34px; border-radius: 50%; border: 0; display: grid; place-items: center; background: var(--card); color: var(--ink); cursor: pointer }
.theme svg { width: 17px; height: 17px }

.stage { border-radius: var(--r-lg); padding: clamp(18px, 3vw, 30px); min-height: 60vh }
.head { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: 12px; margin-bottom: 20px }
h1 { margin: 0; font-size: clamp(24px, 3.4vw, 32px); font-weight: 600; letter-spacing: -.025em; text-wrap: balance; overflow-wrap: anywhere }
.sub { margin: 4px 0 0; color: var(--ink-2); max-width: 70ch }
.tag { font-family: var(--f-num); font-size: 11px; padding: 7px 12px; border-radius: var(--r-pill); background: var(--solid); color: var(--solid-fg); white-space: nowrap }
.tag.fail { background: var(--bad); color: var(--solid-fg) }
.tag.pass { background: var(--good); color: var(--solid-fg) }
.view { animation: unfrost .45s cubic-bezier(.2,.8,.2,1) both; display: flex; flex-direction: column; gap: 14px }
@keyframes unfrost { from { filter: blur(14px); opacity: .25; transform: scale(.985) } to { filter: none; opacity: 1; transform: none } }

.tiles { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px }
.tile { padding: 16px 18px; display: flex; flex-direction: column; gap: 6px; min-width: 0 }
.tile .lbl { font-size: 12px; color: var(--ink-2); display: flex; align-items: center; gap: 6px }
.tile .big { font-size: 30px; font-weight: 500 }
.tile .big small { font-size: 16px; opacity: .5 }
.tile.solid { background: var(--solid); color: var(--solid-fg); border-color: transparent }
.tile.solid .lbl, .tile.solid .note { color: inherit; opacity: .78 }
.note { font-size: 12px; color: var(--ink-2) }
.pill { display: inline-flex; align-items: center; gap: 4px; font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: var(--r-pill); width: fit-content; white-space: nowrap }
.pill.good { background: var(--good-bg); color: var(--good) }
.pill.bad, .pill.high { background: var(--bad-bg); color: var(--bad) }
.pill.critical { background: var(--crit-bg); color: var(--crit) }
.pill.warn, .pill.medium { background: var(--warn-bg); color: var(--warn) }
.pill.low, .pill.info { background: var(--info-bg); color: var(--info) }
.pill.flat { background: var(--card); color: var(--ink-2) }

.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 340px), 1fr)); gap: 14px }
.panel-card { padding: 18px 20px; min-width: 0 }
.panel-card h2 { margin: 0 0 10px; font-size: 15px; font-weight: 600; display: flex; align-items: center; gap: 6px; flex-wrap: wrap }
.panel-card p { margin: 0 0 10px; max-width: 70ch }
.panel-card p:last-child { margin-bottom: 0 }

.bars { display: grid; grid-template-columns: minmax(90px, 140px) minmax(0, 1fr) 40px; gap: 6px 12px; align-items: center }
.bars .name { font-size: 13px }
.track { position: relative; height: 22px; border-radius: 6px; background: color-mix(in srgb, var(--ink-3) 14%, transparent) }
.track i { position: absolute; left: 0; top: 0; bottom: 0; border-radius: 6px; background: var(--c); min-width: 3px }
.bars .val { text-align: right; font-size: 12.5px }

.flist { display: flex; flex-direction: column; gap: 10px }
.finding { padding: 14px 16px; display: grid; grid-template-columns: 92px minmax(0, 1fr); gap: 4px 14px }
.finding .sev { grid-row: span 3; display: flex; flex-direction: column; gap: 6px }
.finding .t { font-weight: 600 }
.finding .addr { font-size: 12.5px; color: var(--ink-2) }
.finding .msg { margin: 0 }
.finding details { grid-column: 2; font-size: 13px; color: var(--ink-2) }
.finding summary { cursor: pointer; color: var(--ink); font-weight: 500 }
.finding details p { margin: 6px 0 0 }
.filters { display: flex; gap: 6px; flex-wrap: wrap }
.filters button { font: inherit; font-size: 12.5px; border: 1px solid var(--glass-edge); background: var(--card); color: var(--ink-2); padding: 6px 12px; border-radius: var(--r-pill); cursor: pointer }
.filters button[aria-pressed="true"] { background: var(--solid); color: var(--solid-fg) }

table { width: 100%; border-collapse: collapse; font-size: 13px }
th { text-align: left; font-weight: 500; color: var(--ink-2); font-size: 12px; padding: 0 10px 10px; white-space: nowrap }
td { padding: 9px 10px; border-top: 1px solid var(--glass-edge); vertical-align: top }
tbody tr:hover td { background: var(--card) }
td.n, th.n { text-align: right; white-space: nowrap }
.scroll { overflow-x: auto }
.scroll table { min-width: 420px }
.empty { color: var(--ink-2); font-style: italic }
.hint { font-size: 11.5px; color: var(--ink-3); margin-top: 12px }

[data-tip] { cursor: help }
.i { flex: none; display: inline-grid; place-items: center; width: 15px; height: 15px; border-radius: 50%; font-size: 10px; font-weight: 700; line-height: 1;
  border: 1px solid currentColor; opacity: .7; font-family: var(--f-ui) }
.i:hover, .i:focus-visible { opacity: 1 }
.tip { position: fixed; z-index: 30; left: 0; top: 0; max-width: min(300px, calc(100vw - 24px)); padding: 11px 13px; border-radius: 14px;
  background: var(--solid); color: var(--solid-fg); font-size: 12.5px; line-height: 1.5; box-shadow: 0 14px 34px -10px var(--shadow);
  pointer-events: none; opacity: 0; transform: translateY(4px); transition: opacity .15s, transform .15s }
.tip.on { opacity: 1; transform: none }
.tip .t { display: block; font-weight: 600; margin-bottom: 3px }

.dock { position: fixed; z-index: 5; left: 50%; transform: translateX(-50%); bottom: calc(16px + env(safe-area-inset-bottom, 0px));
  display: flex; gap: 4px; padding: 6px; border-radius: var(--r-pill); max-width: calc(100vw - 24px); overflow-x: auto }
.dock button { font: inherit; font-size: 13px; font-weight: 500; color: var(--ink-2); background: transparent; border: 0; padding: 9px 15px; border-radius: var(--r-pill); cursor: pointer; transition: background .2s, color .2s; white-space: nowrap }
.dock button:hover { color: var(--ink) }
.dock button[aria-current="page"] { background: var(--card-hi); color: var(--ink); box-shadow: 0 4px 14px -6px var(--shadow) }
button:focus-visible, [tabindex]:focus-visible, summary:focus-visible { outline: 2px solid var(--me); outline-offset: 2px }

@media (prefers-reduced-motion: reduce) { .view { animation: none } .card, .tip, .dock button { transition: none } .card.lift:hover { transform: none } }
@media (max-width: 860px) { .tiles { grid-template-columns: repeat(2, minmax(0, 1fr)) } .bar .chip { display: none } }
@media (max-width: 520px) {
  .who span { display: none }
  .tile .big { font-size: 24px }
  .finding { grid-template-columns: minmax(0, 1fr) }
  .finding .sev { grid-row: auto; flex-direction: row }
  .finding details { grid-column: 1 }
  .dock button { padding: 9px 11px; font-size: 12.5px }
}
</style>
</head>
<body>
<div class="room" aria-hidden="true"><i class="panel"></i><i class="shelf"></i><i class="screen"></i><i class="lamp"></i><i class="sofa"></i><i class="plant"></i><i class="table"></i></div>
<div class="app">
  <header class="bar glass">
    <div class="who" data-tip="who" tabindex="0"><b>TPL</b><span>tf-plan-lint</span></div>
    <div class="mid"><span class="orb" aria-hidden="true"></span><span id="midline">Terraform plan audit</span></div>
    <span class="chip" id="chip" data-tip="data" tabindex="0">plan</span>
    <button class="theme" id="theme" type="button" aria-label="Switch light or dark theme"></button>
  </header>
  <main class="stage glass" id="stage"><noscript>This report needs JavaScript to render. The same data is available with --format json or markdown.</noscript></main>
</div>
<nav class="dock glass" aria-label="Views">
  <button type="button" data-view="overview">Overview</button>
  <button type="button" data-view="findings">Findings</button>
  <button type="button" data-view="changes">Changes</button>
  <button type="button" data-view="unknowns">Unknown &amp; suppressed</button>
</nav>
<div class="tip" id="tip" role="tooltip"></div>
<script type="application/json" id="data">/*PAYLOAD*/</script>
<script>
"use strict";
const D = JSON.parse(document.getElementById("data").textContent);
const SEV = ["critical", "high", "medium", "low", "info"];
const ACTIONS = ["delete", "replace", "create", "update", "read", "no-op", "other"];
const ACOLOR = {"delete": "var(--crit)", "replace": "var(--bad)", "create": "var(--good)", "update": "var(--warn)", "read": "var(--info)", "no-op": "var(--ink-3)", "other": "var(--info)"};
const SCOLOR = {"critical": "var(--crit)", "high": "var(--bad)", "medium": "var(--warn)", "low": "var(--info)", "info": "var(--ink-3)"};
const TIPS = {
  who: `<span class="t">tf-plan-lint</span>Offline audit of a Terraform plan JSON file. It never runs Terraform and never calls a cloud API.`,
  data: `<span class="t">Input</span>The plan file named here, as produced by terraform show -json. Sensitive values were masked while parsing and never reach this page.`,
  threshold: `<span class="t">Fail threshold</span>The check fails (exit code 1) when any finding is at or above this severity.`,
  unknown: `<span class="t">Unknown at plan time</span>Values Terraform only learns during apply. The tool never guesses: it lists them here instead of raising a finding.`,
  destructive: `<span class="t">Destructive changes</span>Deletes and replacements. Stateful types (databases, buckets, keys, volumes) lose data when destroyed.`,
  blast: `<span class="t">Blast radius</span>How many resources each module changes, and how many of those are destroyed or replaced.`,
  suppressed: `<span class="t">Suppressed</span>Findings accepted in the config file. Every suppression must carry a reason.`
};
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g, c => ({"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"}[c]));
const info = key => `<span class="i" data-tip="${key}" tabindex="0" aria-label="What does this mean?">?</span>`;
const stage = document.getElementById("stage"), tip = document.getElementById("tip");
const S = D.summary, F = D.findings;
let sevFilter = "all";

document.getElementById("chip").textContent = D.plan.source + (D.plan.terraform_version ? ", terraform " + D.plan.terraform_version : "");
document.getElementById("midline").textContent = `${S.total_changes} changes, ${F.length} findings, ${D.unknowns.length} unknown`;

function bars(rows) {
  const max = Math.max(1, ...rows.map(r => r.n));
  return `<div class="bars">${rows.map(r => `<span class="name">${esc(r.label)}</span>
    <span class="track" role="img" aria-label="${esc(r.label)}: ${r.n}"><i style="width:${(r.n / max * 100).toFixed(1)}%;--c:${r.c}"></i></span>
    <span class="val num">${r.n}</span>`).join("")}</div>`;
}
function sevPill(s) { return `<span class="pill ${esc(s)}">${esc(s)}</span>`; }

function overview() {
  const fail = D.result.status === "fail";
  const crit = (D.counts.critical || 0) + (D.counts.high || 0);
  const destr = S.destructive.length, statefulD = S.destructive.filter(d => d.stateful).length;
  return `<div class="head"><div><h1>Plan audit: ${esc(D.plan.source)}</h1>
    <p class="sub">${esc(S.total_changes)} resource changes checked against ${Object.keys(D.rules).length} rules. ${fail ? `${D.result.failing} finding(s) at or above ${esc(D.result.fail_on)} fail the check.` : `Nothing at or above ${esc(D.result.fail_on)}.`}</p></div>
    <span class="tag ${fail ? "fail" : "pass"}">${fail ? "FAIL" : "PASS"} at ${esc(D.result.fail_on)}</span></div>
  <div class="tiles">
    <div class="card lift tile solid"><span class="lbl">Failing findings ${info("threshold")}</span><span class="big num">${D.result.failing}<small>/${F.length}</small></span><span class="note">at or above ${esc(D.result.fail_on)}</span></div>
    <div class="card lift tile"><span class="lbl">Critical + high</span><span class="big num">${crit}</span><span class="pill ${crit ? "critical" : "good"}">${D.counts.critical || 0} critical</span></div>
    <div class="card lift tile"><span class="lbl">Destructive changes ${info("destructive")}</span><span class="big num">${destr}</span><span class="pill ${statefulD ? "bad" : "flat"}">${statefulD} stateful</span></div>
    <div class="card lift tile"><span class="lbl">Unknown at plan time ${info("unknown")}</span><span class="big num">${D.unknowns.length}</span><span class="pill flat">not counted as findings</span></div>
  </div>
  <div class="grid2">
    <section class="card panel-card"><h2>Findings by severity</h2>${bars(SEV.map(s => ({label: s, n: D.counts[s] || 0, c: SCOLOR[s]})))}</section>
    <section class="card panel-card"><h2>Changes by action</h2>${bars(ACTIONS.filter(a => S.by_action[a]).map(a => ({label: a, n: S.by_action[a], c: ACOLOR[a]})))}
      ${S.drift.length ? `<p class="hint">${S.drift.length} resource(s) drifted outside Terraform.</p>` : ""}</section>
  </div>
  ${F.length ? `<section class="card panel-card solid-read"><h2>Top findings</h2>${findingList(F.slice(0, 4))}<p class="hint">Open the Findings view for all ${F.length}.</p></section>` : ""}`;
}

function findingList(list) {
  if (!list.length) return `<p class="empty">No findings at this level.</p>`;
  return `<div class="flist">${list.map(f => {
    const r = D.rules[f.rule_id] || {};
    return `<article class="card finding"><div class="sev">${sevPill(f.severity)}<span class="pill flat num">${esc(f.rule_id)}</span></div>
      <div class="t">${esc(f.title)}</div>
      <div class="addr"><code>${esc(f.address)}</code>, ${esc(f.action)}${f.module !== "(root)" ? `, module ${esc(f.module)}` : ""}</div>
      <p class="msg">${esc(f.message)}.</p>
      <details><summary>Why it matters and how to fix it</summary><p>${esc(r.explanation)}</p><p><b>Fix:</b> ${esc(f.fix)}</p></details></article>`;
  }).join("")}</div>`;
}

function findings() {
  const list = sevFilter === "all" ? F : F.filter(f => f.severity === sevFilter);
  const btn = (k, label) => `<button type="button" data-sev="${k}" aria-pressed="${sevFilter === k}">${esc(label)}</button>`;
  return `<div class="head"><div><h1>Findings</h1><p class="sub">Sorted by severity. Each one names the resource address from the plan, never an attribute value.</p></div>
    <span class="tag">${F.length} shown</span></div>
    <div class="filters" role="group" aria-label="Filter by severity">${btn("all", "All " + F.length)}${SEV.filter(s => D.counts[s]).map(s => btn(s, s + " " + D.counts[s])).join("")}</div>
    <section class="card panel-card solid-read">${findingList(list)}</section>`;
}

function changes() {
  const d = S.destructive;
  return `<div class="head"><div><h1>Changes</h1><p class="sub">Destructive changes first, then blast radius by module.</p></div>
    <span class="tag">${S.total_changes} changes</span></div>
  <section class="card panel-card solid-read"><h2>Destructive changes ${info("destructive")}</h2>
    ${d.length ? `<div class="scroll"><table><thead><tr><th>Action</th><th>Resource</th><th>Stateful</th><th>Why</th></tr></thead><tbody>
    ${d.map(x => `<tr><td><span class="pill ${x.action === "delete" ? "critical" : "high"}">${esc(x.action)}</span><div class="note num">${esc(x.actions.join(", "))}</div></td>
      <td><code>${esc(x.address)}</code></td><td>${x.stateful ? `<span class="pill bad">stateful</span>` : `<span class="pill flat">no</span>`}</td>
      <td>${esc(x.replace_paths.join(", ") || x.action_reason || "")}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">No deletes or replacements.</p>`}</section>
  <div class="grid2">
  <section class="card panel-card solid-read"><h2>Blast radius by module ${info("blast")}</h2>
    <div class="scroll"><table><thead><tr><th>Module</th><th class="n">Changes</th><th class="n">Destructive</th><th class="n">Unchanged</th></tr></thead><tbody>
    ${S.modules.map(m => `<tr><td><code>${esc(m.module)}</code></td><td class="n num">${m.changes}</td><td class="n num">${m.destructive}</td><td class="n num">${m.unchanged}</td></tr>`).join("")}
    </tbody></table></div></section>
  <section class="card panel-card"><h2>Drift and outputs</h2>
    ${S.drift.length ? `<p>${S.drift.length} resource(s) changed outside Terraform:</p><ul>${S.drift.map(x => `<li><code>${esc(x.address)}</code> (${esc(x.action)})</li>`).join("")}</ul>` : `<p class="empty">No drift reported.</p>`}
    <p>Output changes: ${Object.keys(S.outputs).length ? Object.entries(S.outputs).map(([k, v]) => `${v} ${esc(k)}`).join(", ") : "none"}.</p>
    ${S.imports ? `<p>${S.imports} import(s), ${S.moved} moved.</p>` : ""}</section>
  </div>`;
}

function unknowns() {
  const u = D.unknowns, s = D.suppressed;
  return `<div class="head"><div><h1>Unknown and suppressed</h1><p class="sub">What the tool could not decide from the plan, and what the team chose to accept.</p></div></div>
  <section class="card panel-card solid-read"><h2>Unknown at plan time ${info("unknown")}</h2>
    ${u.length ? `<div class="scroll"><table><thead><tr><th>Rule</th><th>Resource</th><th>Attribute</th><th>Why</th></tr></thead><tbody>
    ${u.map(x => `<tr><td class="num">${esc(x.rule_id)}</td><td><code>${esc(x.address)}</code></td><td><code>${esc(x.attribute)}</code></td><td>${esc(x.reason)}</td></tr>`).join("")}</tbody></table></div>` : `<p class="empty">Every checked value was known at plan time.</p>`}</section>
  <div class="grid2">
  <section class="card panel-card solid-read"><h2>Suppressed ${info("suppressed")}</h2>
    ${s.length ? `<ul>${s.map(x => `<li><b class="num">${esc(x.rule_id)}</b> <code>${esc(x.address)}</code>: ${esc(x.reason)}</li>`).join("")}</ul>` : `<p class="empty">None.</p>`}</section>
  <section class="card panel-card"><h2>Baseline and warnings</h2>
    <p>${D.result.baseline_used ? `${D.baselined.length} finding(s) already in the baseline are hidden.` : "No baseline file used."}</p>
    ${D.hidden_below_min_severity ? `<p>${D.hidden_below_min_severity} finding(s) below ${esc(D.result.min_severity)} are hidden.</p>` : ""}
    ${D.warnings.length ? `<ul>${D.warnings.map(w => `<li>${esc(w)}</li>`).join("")}</ul>` : `<p class="empty">No warnings.</p>`}</section>
  </div>`;
}

/* Tooltips: hover with a mouse, focus with a keyboard, tap on a phone */
let tipFor = null;
function showTip(el) {
  const html = TIPS[el.dataset.tip];
  if (!html) return hideTip();
  tipFor = el; tip.innerHTML = html; tip.classList.add("on");
  const r = el.getBoundingClientRect(), t = tip.getBoundingClientRect(), pad = 12;
  const left = Math.max(pad, Math.min(r.left + r.width / 2 - t.width / 2, innerWidth - t.width - pad));
  let top = r.top - t.height - 10;
  if (top < pad) top = Math.min(r.bottom + 10, innerHeight - t.height - pad);
  tip.style.left = left + "px"; tip.style.top = Math.max(pad, top) + "px";
}
function hideTip() { tipFor = null; tip.classList.remove("on"); }
document.addEventListener("pointerover", e => {
  if (e.pointerType !== "mouse") return;
  const el = e.target.closest("[data-tip]");
  if (el && el !== tipFor) showTip(el); else if (!el && tipFor) hideTip();
});
document.addEventListener("click", e => {
  const sev = e.target.closest("[data-sev]");
  if (sev) { sevFilter = sev.dataset.sev; show("findings", true); return; }
  const el = e.target.closest("[data-tip]");
  if (el) { el === tipFor && e.pointerType !== "mouse" ? hideTip() : showTip(el); } else hideTip();
});
document.addEventListener("focusin", e => { const el = e.target.closest("[data-tip]"); if (el && e.target === el) showTip(el); });
document.addEventListener("focusout", hideTip);
document.addEventListener("keydown", e => { if (e.key === "Escape") hideTip(); });
addEventListener("scroll", hideTip, {passive: true});

/* Theme: ?theme=dark|light in the URL wins, then the saved choice, then the system setting */
const root = document.documentElement, themeBtn = document.getElementById("theme");
const SUN = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>`;
const MOON = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>`;
function isDark() { return root.dataset.theme ? root.dataset.theme === "dark" : matchMedia("(prefers-color-scheme: dark)").matches; }
function paintThemeBtn() { themeBtn.innerHTML = isDark() ? SUN : MOON; themeBtn.setAttribute("aria-pressed", String(isDark())); }
let saved = null;
try { saved = localStorage.getItem("tpl-theme"); } catch (_) {}
const asked = new URLSearchParams(location.search).get("theme");
if (asked === "dark" || asked === "light") root.dataset.theme = asked; else if (saved === "dark" || saved === "light") root.dataset.theme = saved;
themeBtn.addEventListener("click", () => {
  root.dataset.theme = isDark() ? "light" : "dark";
  try { localStorage.setItem("tpl-theme", root.dataset.theme); } catch (_) {}
  paintThemeBtn();
});
paintThemeBtn();

const VIEWS = {overview, findings, changes, unknowns};
let current = "overview";
function show(name, keepHash) {
  hideTip();
  current = VIEWS[name] ? name : "overview";
  stage.innerHTML = `<div class="view">${VIEWS[current]()}</div>`;
  document.querySelectorAll(".dock button").forEach(b => b.dataset.view === current ? b.setAttribute("aria-current", "page") : b.removeAttribute("aria-current"));
  if (!keepHash) { try { history.replaceState(null, "", location.search + "#" + current); } catch (_) {} scrollTo({top: 0}); }
}
document.querySelectorAll(".dock button").forEach(b => b.addEventListener("click", () => show(b.dataset.view)));
addEventListener("hashchange", () => show(location.hash.slice(1), true));
show(location.hash.slice(1), true);
</script>
</body>
</html>
"""
