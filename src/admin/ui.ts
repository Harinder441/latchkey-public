import { html, raw } from 'hono/html';
import type { HtmlEscapedString } from 'hono/utils/html';
import type { DiffLine } from '../proposals.js';
import type { AccessLevel, AccountKind, ConfigAccess, SliceStatus } from '../types.js';

export type Html = HtmlEscapedString | Promise<HtmlEscapedString>;

const CSS = `@font-face { font-family: 'Lk Separator'; src: local('Helvetica Neue'), local('Helvetica'), local('Arial'); unicode-range: U+00B7; }
:root {
  color-scheme: dark;
  --asphalt: #22272b; --shoulder: #2c3237; --kerb: #1d2226; --raised: #343b41; --ink: #ecefea;
  --green: #0f7a57; --amber: #f2b01e; --red: #e5484d;
  --line: rgb(236 239 234 / 0.11); --line-strong: rgb(236 239 234 / 0.2);
  --muted: rgb(236 239 234 / 0.66); --faint: rgb(236 239 234 / 0.5);
  --green-ink: #5cc79a; --red-ink: #f07a7e; --amber-ink: #f2c45e; --code-bg: #1a1e21;
  --add: #5cc79a; --del: #f07a7e; --add-bg: rgb(15 122 87 / 0.18); --del-bg: rgb(229 72 77 / 0.14);
  --focus: #f2b01e;
  --ui: 'Lk Separator', 'Overpass', system-ui, -apple-system, sans-serif;
  --code: 'Lk Separator', 'Overpass Mono', ui-monospace, Menlo, monospace;
  --t-xs: 12px; --t-s: 13.5px; --t-m: 15px; --t-l: 18px; --t-xl: 22px;
  --r-tag: 3px; --r-ctl: 6px; --r-sheet: 12px;
}
@media (prefers-color-scheme: light) {
  :root {
    color-scheme: light;
    --asphalt: #e8ecea; --shoulder: #f8faf9; --kerb: #dde3e0; --raised: #d2d9d6; --ink: #1c2125;
    --green: #0b6b4c; --red: #c9323a;
    --line: rgb(28 33 37 / 0.12); --line-strong: rgb(28 33 37 / 0.22);
    --muted: rgb(28 33 37 / 0.74); --faint: rgb(28 33 37 / 0.56);
    --green-ink: #0b6b4c; --red-ink: #b02a31; --amber-ink: #8a5a00; --code-bg: #f1f4f2;
    --add: #0b6b4c; --del: #b02a31; --add-bg: rgb(11 107 76 / 0.1); --del-bg: rgb(201 50 58 / 0.09);
    --focus: #0b6b4c;
  }
}
@media (max-width: 720px) { :root { --t-m: 16px; } }

* { box-sizing: border-box; }
html, body { margin: 0; }
body { background: var(--asphalt); color: var(--ink); font: 400 var(--t-m)/1.45 var(--ui); font-variant-numeric: tabular-nums; -webkit-font-smoothing: antialiased; -webkit-text-size-adjust: 100%; }
a { color: inherit; }
button, input, select, textarea { font: inherit; color: inherit; }
button { cursor: pointer; }
:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; border-radius: 3px; }
code, .mono { font-family: var(--code); font-variant-ligatures: none; }
code { font-size: 0.88em; }
.muted { color: var(--muted); } .faint { color: var(--faint); }
h1, h2, h3 { margin: 0; line-height: 1.25; }
[hidden] { display: none !important; }
svg.i { width: 16px; height: 16px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }

/* top bar */
.top { position: sticky; top: 0; z-index: 20; background: var(--kerb); border-bottom: 1px solid var(--line); }
.top-in { max-width: 1080px; margin: 0 auto; display: flex; align-items: center; gap: 18px; height: 56px; padding: 0 20px; }
.brand { display: flex; align-items: center; gap: 8px; font-weight: 800; font-size: 17px; text-decoration: none; letter-spacing: -0.01em; }
.brand .mark { width: 26px; height: 26px; border-radius: 7px; display: grid; place-items: center; background: var(--green); color: #fff; }
.brand .mark svg { width: 15px; height: 15px; }
.tabs { display: flex; gap: 2px; }
.tab { position: relative; display: inline-flex; align-items: center; gap: 7px; height: 56px; padding: 0 12px; text-decoration: none; font-weight: 600; font-size: var(--t-s); color: var(--muted); border-bottom: 2px solid transparent; }
.tab:hover { color: var(--ink); }
.tab[aria-current='page'] { color: var(--ink); border-bottom-color: var(--amber); }
.count { display: inline-grid; place-items: center; min-width: 18px; height: 18px; padding: 0 5px; border-radius: 9px; background: var(--amber); color: #1c2125; font: 700 11px/1 var(--ui); }
.top-r { margin-left: auto; display: flex; align-items: center; gap: 8px; }

/* layout */
main { max-width: 1080px; margin: 0 auto; padding: 22px 20px 60px; }
.head { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; margin-bottom: 18px; }
.head h1 { font-size: var(--t-xl); font-weight: 800; }
.head .sub { width: 100%; margin-top: -6px; font-size: var(--t-s); color: var(--muted); }
.head .r { margin-left: auto; display: flex; gap: 8px; }
.crumb { display: inline-flex; align-items: center; gap: 4px; font-size: var(--t-s); font-weight: 600; color: var(--muted); text-decoration: none; margin-bottom: 10px; }
.crumb:hover { color: var(--ink); }
.grid2 { display: grid; grid-template-columns: minmax(0, 1.35fr) minmax(0, 1fr); gap: 24px; align-items: start; }
.sec { margin-bottom: 26px; }
.sec > h2 { display: flex; align-items: baseline; gap: 8px; font-size: var(--t-m); font-weight: 700; margin-bottom: 10px; }
.sec > h2 .more { margin-left: auto; font-size: var(--t-xs); font-weight: 600; color: var(--muted); text-decoration: none; }
.sec > h2 .more:hover { color: var(--ink); }

/* atoms */
.btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; min-height: 34px; padding: 0 13px; border-radius: var(--r-ctl); border: 1px solid var(--line-strong); background: transparent; font-weight: 600; font-size: var(--t-s); line-height: 1; white-space: nowrap; text-decoration: none; }
.btn:hover { background: var(--raised); }
.btn.go { background: var(--green); border-color: var(--green); color: #fff; }
.btn.go:hover { filter: brightness(1.1); }
.btn.deny { border-color: color-mix(in srgb, var(--red) 70%, transparent); color: var(--red-ink); }
.btn.danger { background: var(--red); border-color: var(--red); color: #fff; }
.btn.quiet { border-color: transparent; color: var(--muted); }
.btn.quiet:hover { color: var(--ink); }
.btn.sm { min-height: 28px; padding: 0 9px; font-size: var(--t-xs); }
.btn.lg { min-height: 42px; padding: 0 18px; font-size: var(--t-m); }
.btn:disabled { opacity: 0.5; cursor: default; }
.icon-btn { width: 34px; height: 34px; display: inline-grid; place-items: center; padding: 0; border: 0; border-radius: var(--r-ctl); background: none; color: var(--muted); }
.icon-btn:hover { background: var(--raised); color: var(--ink); }
.dot { width: 8px; height: 8px; border-radius: 50%; flex: none; display: inline-block; }
.dot.ok { background: var(--green-ink); } .dot.reconnect { background: var(--amber); } .dot.error { background: var(--red); } .dot.disconnected { background: transparent; box-shadow: inset 0 0 0 1.5px var(--faint); }
.status { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-xs); font-weight: 600; white-space: nowrap; }
.status.ok { color: var(--green-ink); } .status.reconnect { color: var(--amber-ink); } .status.error { color: var(--red-ink); } .status.disconnected { color: var(--muted); }
.chip { display: inline-flex; align-items: center; gap: 4px; padding: 0 6px; border-radius: var(--r-tag); border: 1px solid var(--line-strong); font: 500 11.5px/19px var(--code); color: var(--muted); white-space: nowrap; }
.chip.read { color: var(--green-ink); border-color: color-mix(in srgb, var(--green-ink) 45%, transparent); }
.chip.write { color: var(--amber-ink); border-color: color-mix(in srgb, var(--amber) 55%, transparent); }
.chip.secret { color: var(--red-ink); border-color: color-mix(in srgb, var(--red) 55%, transparent); }
.chips { display: flex; flex-wrap: wrap; gap: 4px; }
.card { background: var(--shoulder); border: 1px solid var(--line); border-radius: var(--r-sheet); }
.card.pad { padding: 16px; }
.list { list-style: none; margin: 0; padding: 0; }
.kicon { width: 34px; height: 34px; border-radius: 8px; display: grid; place-items: center; flex: none; background: var(--raised); color: var(--ink); }
.kicon.gmail { background: color-mix(in srgb, var(--red) 22%, var(--shoulder)); color: var(--red-ink); }
.kicon.gdrive { background: color-mix(in srgb, #4f9cf9 22%, var(--shoulder)); color: #8fc0ff; }
.kicon.mcp { background: color-mix(in srgb, #7c8cff 22%, var(--shoulder)); color: #a9b4ff; }
.kicon.http { background: color-mix(in srgb, var(--green) 24%, var(--shoulder)); color: var(--green-ink); }
.kicon.secret { background: color-mix(in srgb, var(--amber) 22%, var(--shoulder)); color: var(--amber-ink); }
.kicon.web { background: color-mix(in srgb, #4fc4c9 22%, var(--shoulder)); color: #8fe3e6; }
.kicon svg { width: 17px; height: 17px; }
.empty { padding: 22px; text-align: center; color: var(--muted); font-size: var(--t-s); }
label.f { display: grid; gap: 5px; font-size: var(--t-s); font-weight: 600; margin-bottom: 14px; }
label.f .hint { font-weight: 400; color: var(--muted); font-size: var(--t-xs); }
input.in, select.in, textarea.in { width: 100%; min-height: 38px; padding: 7px 10px; border: 1px solid var(--line-strong); border-radius: var(--r-ctl); background: var(--kerb); outline: none; font-size: var(--t-s); }
textarea.in { min-height: 84px; font-family: var(--code); resize: vertical; }
input.in:focus, select.in:focus, textarea.in:focus { border-color: var(--focus); }
.seg { display: inline-flex; border: 1px solid var(--line-strong); border-radius: var(--r-ctl); overflow: hidden; }
.seg button { border: 0; background: none; padding: 0 12px; min-height: 30px; font-size: var(--t-xs); font-weight: 600; color: var(--muted); }
.seg button[aria-pressed='true'] { background: var(--raised); color: var(--ink); }
pre.code { margin: 0; padding: 12px 14px; background: var(--code-bg); border: 1px solid var(--line); border-radius: var(--r-ctl); font: 12.5px/1.55 var(--code); overflow-x: auto; white-space: pre-wrap; word-break: break-all; }
.copyrow { position: relative; }
.copyrow .btn { position: absolute; top: 8px; right: 8px; background: var(--shoulder); }
.note { display: flex; gap: 10px; padding: 10px 12px; border-radius: var(--r-ctl); font-size: var(--t-s); background: var(--kerb); border: 1px solid var(--line); }
.note.warn { background: color-mix(in srgb, var(--amber) 12%, var(--shoulder)); border-color: color-mix(in srgb, var(--amber) 40%, transparent); }
.note.stop { background: color-mix(in srgb, var(--red) 11%, var(--shoulder)); border-color: color-mix(in srgb, var(--red) 40%, transparent); }
.note.good { background: color-mix(in srgb, var(--green) 14%, var(--shoulder)); border-color: color-mix(in srgb, var(--green) 45%, transparent); }
.note svg { margin-top: 2px; }

/* home */
.stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 10px; margin-bottom: 24px; }
.stat { padding: 14px 16px; text-decoration: none; display: block; }
.stat:hover { border-color: var(--line-strong); }
.stat .n { font-size: 26px; font-weight: 800; line-height: 1.1; }
.stat .l { font-size: var(--t-xs); font-weight: 600; color: var(--muted); margin-top: 2px; }
.stat.warn .n { color: var(--amber-ink); } .stat.bad .n { color: var(--red-ink); }
.need { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 12px; align-items: center; padding: 11px 14px; margin-bottom: 6px; background: var(--shoulder); border-radius: var(--r-ctl); box-shadow: inset 3px 0 0 var(--amber); text-decoration: none; font-size: var(--t-s); }
.need.stop { box-shadow: inset 3px 0 0 var(--red); }
.need.ask { box-shadow: inset 3px 0 0 #7c8cff; }
.need .t { font-weight: 700; } .need .s { font-size: var(--t-xs); color: var(--muted); }
.allgood { display: flex; gap: 10px; align-items: center; padding: 14px; font-size: var(--t-s); color: var(--muted); }

/* activity rows */
.act { display: grid; grid-template-columns: 52px 18px minmax(0, 1fr) auto; gap: 10px; align-items: center; padding: 8px 4px; border-bottom: 1px solid var(--line); font-size: var(--t-s); }
.act:last-child { border-bottom: 0; }
.act .at { font: 500 var(--t-xs)/1 var(--code); color: var(--faint); }
.act .w { min-width: 0; }
.act .w .a { font-family: var(--code); font-size: 12.5px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: block; }
.act .w .d { font-size: var(--t-xs); color: var(--muted); white-space: nowrap; overflow: hidden; text-overflow: ellipsis; display: block; }
.act .ok { color: var(--green-ink); } .act .no { color: var(--red-ink); }
.act .who { font-size: var(--t-xs); color: var(--muted); text-align: right; white-space: nowrap; }
.day { font-size: var(--t-xs); font-weight: 700; text-transform: uppercase; letter-spacing: 0.05em; color: var(--faint); padding: 14px 4px 4px; }
.door { display: inline-block; font: 600 10.5px/16px var(--ui); text-transform: uppercase; letter-spacing: 0.04em; padding: 0 5px; border-radius: var(--r-tag); background: var(--raised); color: var(--muted); margin-right: 6px; vertical-align: 1px; }

/* accounts */
.acct { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 14px; align-items: center; padding: 14px 16px; border-bottom: 1px solid var(--line); text-decoration: none; }
.acct:last-child { border-bottom: 0; }
.acct:hover { background: color-mix(in srgb, var(--ink) 3%, transparent); }
.acct .n { font-weight: 700; } .acct .lbl { font-size: var(--t-xs); color: var(--muted); }
.acct .levels { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px; }
.lvl { display: inline-flex; align-items: center; gap: 6px; padding: 2px 8px; border-radius: 999px; background: var(--kerb); border: 1px solid var(--line); font-size: var(--t-xs); font-weight: 600; }
.acct .used { font-size: var(--t-xs); color: var(--muted); text-align: right; }
.access { padding: 16px; margin-bottom: 12px; }
.access-h { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
.access-h h3 { font-size: var(--t-l); font-weight: 800; }
.access-h .r { margin-left: auto; display: flex; gap: 6px; }
.kv { display: grid; grid-template-columns: 130px minmax(0, 1fr); gap: 8px 14px; font-size: var(--t-s); margin-top: 14px; }
.kv dt { color: var(--muted); font-weight: 600; font-size: var(--t-xs); padding-top: 2px; }
.kv dd { margin: 0; min-width: 0; }
.kv dd > .chips { display: inline-flex; vertical-align: middle; margin-right: 4px; }
.tools { display: grid; grid-template-columns: repeat(auto-fill, minmax(220px, 1fr)); gap: 4px 12px; margin-top: 4px; }
.tool { display: flex; align-items: center; gap: 8px; font: 500 12.5px/1.3 var(--code); padding: 5px 0; }
.tool input { accent-color: var(--green); width: 16px; height: 16px; }
.tool.off { color: var(--faint); text-decoration: line-through; }
.ro { font: 600 10px/14px var(--ui); color: var(--green-ink); border: 1px solid color-mix(in srgb, var(--green-ink) 40%, transparent); border-radius: 3px; padding: 0 4px; text-transform: uppercase; letter-spacing: 0.03em; }

/* wizard */
.steps { display: flex; gap: 6px; margin-bottom: 20px; flex-wrap: wrap; }
.stp { display: inline-flex; align-items: center; gap: 7px; font-size: var(--t-xs); font-weight: 700; color: var(--faint); }
.stp i { font-style: normal; width: 20px; height: 20px; border-radius: 50%; display: grid; place-items: center; border: 1.5px solid currentColor; font-size: 11px; }
.stp.on { color: var(--ink); } .stp.on i { background: var(--amber); border-color: var(--amber); color: #1c2125; }
.stp.done { color: var(--green-ink); } .stp.done i { background: var(--green); border-color: var(--green); color: #fff; }
.stp + .stp::before { content: ''; width: 18px; height: 1.5px; background: var(--line-strong); }
.kinds { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.kind { text-align: left; padding: 16px; display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; align-items: start; border: 1px solid var(--line); background: var(--shoulder); border-radius: var(--r-sheet); }
.kind:hover, .kind[aria-pressed='true'] { border-color: var(--amber); }
.kind .kicon { grid-row: span 2; }
.kind b { font-size: var(--t-m); } .kind span { font-size: var(--t-xs); color: var(--muted); }
.choice { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 4px 12px; padding: 14px 16px; margin-bottom: 10px; border: 1px solid var(--line-strong); border-radius: var(--r-sheet); background: var(--shoulder); cursor: pointer; }
.choice:has(input:checked) { border-color: var(--green-ink); background: color-mix(in srgb, var(--green) 10%, var(--shoulder)); }
.choice input { grid-row: span 3; margin-top: 3px; width: 18px; height: 18px; accent-color: var(--green); }
.choice > b { font-size: var(--t-m); display: flex; gap: 8px; align-items: center; }
.choice .d { font-size: var(--t-s); color: var(--muted); }
.choice .x { font-size: var(--t-xs); color: var(--faint); }
.wiz { max-width: 640px; }
.wiz-foot { display: flex; gap: 8px; margin-top: 20px; }
.wiz-foot .r { margin-left: auto; display: flex; gap: 8px; }
.connect-row { display: flex; align-items: center; gap: 12px; padding: 14px 16px; border-bottom: 1px solid var(--line); flex-wrap: wrap; }
.connect-row:last-child { border-bottom: 0; }
.connect-row .t { font-weight: 700; } .connect-row .s { font-size: var(--t-xs); color: var(--muted); }
.connect-row .r { margin-left: auto; }
.picks { display: flex; flex-wrap: wrap; gap: 8px; }
.pick { display: inline-flex; align-items: center; gap: 8px; padding: 7px 12px; border: 1px solid var(--line-strong); border-radius: 999px; font-size: var(--t-s); font-weight: 600; cursor: pointer; }
.pick:has(input:checked) { border-color: var(--green-ink); background: color-mix(in srgb, var(--green) 14%, transparent); }
.pick input { accent-color: var(--green); }

/* clients */
.client { padding: 16px; margin-bottom: 12px; }
.client-h { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; }
.client-h .n { font-weight: 800; font-size: var(--t-l); font-family: var(--code); }
.client-h .r { margin-left: auto; display: flex; gap: 6px; }
.uses { margin-top: 12px; display: grid; gap: 6px; }
.use { display: grid; grid-template-columns: 160px minmax(0, 1fr); gap: 10px; font-size: var(--t-s); align-items: center; }
.use > span:first-child { color: var(--muted); font-weight: 600; font-size: var(--t-xs); }
.matrix-wrap { overflow-x: auto; }
table.matrix { border-collapse: separate; border-spacing: 0; width: 100%; font-size: var(--t-s); }
table.matrix th, table.matrix td { padding: 9px 12px; border-bottom: 1px solid var(--line); text-align: center; white-space: nowrap; }
table.matrix th { font: 600 12px/1.2 var(--code); color: var(--muted); position: sticky; top: 0; background: var(--shoulder); }
table.matrix td:first-child, table.matrix th:first-child { text-align: left; position: sticky; left: 0; background: var(--shoulder); }
table.matrix tr.grp td { font-weight: 800; font-size: var(--t-xs); text-transform: uppercase; letter-spacing: 0.04em; color: var(--faint); padding-top: 16px; text-align: left; }
table.matrix input { width: 18px; height: 18px; accent-color: var(--green); }
td.dirty { background: color-mix(in srgb, var(--amber) 14%, transparent) !important; }
.savebar { position: sticky; bottom: 12px; margin-top: 14px; display: flex; gap: 10px; align-items: center; padding: 10px 14px; border-radius: var(--r-sheet); background: var(--raised); border: 1px solid var(--line-strong); box-shadow: 0 8px 24px rgb(0 0 0 / 0.25); font-size: var(--t-s); font-weight: 600; }
.savebar .r { margin-left: auto; display: flex; gap: 8px; }

/* approvals */
.prop { display: grid; grid-template-columns: auto minmax(0, 1fr) auto; gap: 14px; align-items: center; padding: 14px 16px; border-bottom: 1px solid var(--line); text-decoration: none; }
.prop:last-child { border-bottom: 0; }
.prop:hover { background: color-mix(in srgb, var(--ink) 3%, transparent); }
.prop .t { font-weight: 700; } .prop .s { font-size: var(--t-xs); color: var(--muted); margin-top: 2px; }
.prop .when { font-size: var(--t-xs); color: var(--faint); text-align: right; white-space: nowrap; }
.avatar { width: 34px; height: 34px; border-radius: 50%; display: grid; place-items: center; background: color-mix(in srgb, #7c8cff 24%, var(--shoulder)); color: #b8c1ff; font: 700 12px/1 var(--code); flex: none; }
.pstate { font: 700 11px/18px var(--ui); text-transform: uppercase; letter-spacing: 0.04em; padding: 0 7px; border-radius: var(--r-tag); }
.pstate.pending { background: color-mix(in srgb, var(--amber) 22%, transparent); color: var(--amber-ink); }
.pstate.applied { background: var(--add-bg); color: var(--add); }
.pstate.rejected, .pstate.failed { background: var(--del-bg); color: var(--del); }
.pstate.expired { background: var(--raised); color: var(--muted); }
.who { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 12px; align-items: center; }
.who .n { font-weight: 700; } .who .s { font-size: var(--t-xs); color: var(--muted); }
.reason { margin-top: 12px; padding: 12px 14px; border-left: 3px solid #7c8cff; background: var(--kerb); border-radius: 0 var(--r-ctl) var(--r-ctl) 0; font-size: var(--t-s); }
.reason .q { font-size: var(--t-xs); color: var(--faint); font-weight: 700; margin-bottom: 4px; }
.op { margin-top: 14px; border: 1px solid var(--line); border-radius: var(--r-sheet); overflow: hidden; background: var(--shoulder); }
.op-h { display: flex; align-items: center; gap: 10px; padding: 10px 14px; background: var(--kerb); border-bottom: 1px solid var(--line); font-weight: 700; font-size: var(--t-s); flex-wrap: wrap; }
.op-h .k { font: 600 11px/1 var(--code); color: var(--muted); margin-left: auto; }
.op-h .keep { display: inline-flex; align-items: center; gap: 6px; font-size: var(--t-xs); font-weight: 600; color: var(--muted); padding-right: 6px; border-right: 1px solid var(--line); }
.op-h .keep input { accent-color: var(--green); width: 16px; height: 16px; }
.op.dropped .diff { opacity: 0.35; text-decoration: line-through; }
.diff { font: 13px/1.6 var(--code); }
.diff div { padding: 1px 14px; display: grid; grid-template-columns: 16px 140px minmax(0, 1fr); gap: 8px; }
.diff div > span:nth-child(2) { color: var(--muted); }
.diff .add { background: var(--add-bg); } .diff .add > span:first-child { color: var(--add); }
.diff .del { background: var(--del-bg); } .diff .del > span:first-child { color: var(--del); }
.diff .del > span:last-child { text-decoration: line-through; text-decoration-color: color-mix(in srgb, var(--del) 60%, transparent); }
.diff .same { color: var(--faint); }
.diff .ed input, .diff .ed select { width: 100%; min-height: 26px; padding: 2px 6px; border: 1px solid var(--focus); border-radius: 4px; background: var(--kerb); font: 13px var(--code); }
.risks { display: grid; gap: 6px; margin-top: 14px; }
.decide { display: flex; gap: 8px; margin-top: 18px; flex-wrap: wrap; align-items: center; }
.decide .r { margin-left: auto; display: flex; gap: 8px; }
.side .card + .card { margin-top: 12px; }
.side h3 { font-size: var(--t-s); font-weight: 700; margin-bottom: 8px; }
.timeline { list-style: none; margin: 0; padding: 0; font-size: var(--t-s); }
.timeline li { display: grid; grid-template-columns: 12px minmax(0, 1fr); gap: 10px; padding: 4px 0; }
.timeline li .dot { margin-top: 6px; }

/* filters */
.filters { display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 12px; align-items: center; }
.filters .in { width: auto; min-height: 34px; }
.filters .search { flex: 1; min-width: 200px; }

.scrim { position: fixed; inset: 0; z-index: 50; background: rgb(0 0 0 / 0.5); display: grid; place-items: center; padding: 20px; }
.sheet { width: min(520px, 100%); max-height: calc(100vh - 40px); overflow: auto; background: var(--shoulder); border: 1px solid var(--line-strong); border-radius: var(--r-sheet); padding: 20px; box-shadow: 0 20px 50px rgb(0 0 0 / 0.4); }
.sheet h2 { font-size: var(--t-l); font-weight: 800; margin-bottom: 6px; }
.sheet .foot { display: flex; gap: 8px; justify-content: flex-end; margin-top: 18px; }
.passkey { display: grid; place-items: center; gap: 10px; padding: 18px 0 6px; text-align: center; }
.passkey .ring { width: 64px; height: 64px; border-radius: 50%; display: grid; place-items: center; border: 2px solid var(--amber); color: var(--amber-ink); }
.passkey .ring svg { width: 28px; height: 28px; }
.passkey.done .ring { border-color: var(--green-ink); color: var(--green-ink); }

/* mobile */
@media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } }
@media (max-width: 720px) {
  .top-in { padding: 0 12px; height: 52px; }
  .tabs { position: fixed; z-index: 30; left: 0; right: 0; bottom: 0; background: var(--kerb); border-top: 1px solid var(--line); padding: 0 4px env(safe-area-inset-bottom); justify-content: space-around; }
  .tab { flex-direction: column; gap: 3px; height: 58px; padding: 0 6px; font-size: 11px; border-bottom: 0; border-top: 2px solid transparent; flex: 1; justify-content: center; }
  .tab[aria-current='page'] { border-top-color: var(--amber); }
  .tab svg.i { width: 20px; height: 20px; }
  .tab .count { position: absolute; top: 6px; left: calc(50% + 6px); }
  main { padding: 16px 12px 96px; }
  .stats { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .kinds { grid-template-columns: 1fr; }
  .kv { grid-template-columns: 1fr; gap: 2px; }
  .kv dd { margin-bottom: 8px; }
  .use { grid-template-columns: 1fr; gap: 2px; }
  .act { grid-template-columns: 44px 16px minmax(0, 1fr); }
  .act .who { grid-column: 3; text-align: left; margin-top: -6px; }
  .prop { grid-template-columns: auto minmax(0, 1fr); }
  .prop .when { grid-column: 2; text-align: left; }
  .diff div { grid-template-columns: 14px minmax(0, 1fr); row-gap: 0; padding: 3px 12px; }
  .diff div > span:nth-child(2) { grid-column: 2; font-size: 11px; line-height: 1.4; }
  .diff div > span:nth-child(3) { grid-column: 2; }
  .decide.sticky { position: sticky; bottom: 66px; background: var(--asphalt); padding: 10px 0; margin: 10px 0 0; border-top: 1px solid var(--line); }
  .decide .r { margin-left: 0; width: 100%; }
  .decide .r .btn { flex: 1; min-height: 44px; }
  .scrim { place-items: end center; padding: 0; }
  .sheet { border-radius: var(--r-sheet) var(--r-sheet) 0 0; width: 100%; padding-bottom: calc(20px + env(safe-area-inset-bottom)); }
  .btn { min-height: 40px; }
  .btn.sm { min-height: 34px; }
  .hide-m { display: none !important; }
  .savebar { bottom: 70px; }
}

/* server-rendered extras */
@media (prefers-color-scheme: light) { .kicon.mcp, .avatar { color: #3c4bc4; } }
form.inline { display: inline; }
.seg > a { display: inline-flex; align-items: center; padding: 0 12px; min-height: 30px; font-size: var(--t-xs); font-weight: 600; color: var(--muted); text-decoration: none; }
.seg > a[aria-pressed='true'] { background: var(--raised); color: var(--ink); }
.copyrow pre.code { padding-right: 84px; }
.ctl { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.op.dropped .diff { opacity: 0.45; }
.keep { display: inline-flex; align-items: center; gap: 6px; font-weight: 600; font-size: var(--t-xs); }
.keep input { width: 16px; height: 16px; accent-color: var(--green); }
details.more > summary { list-style: none; cursor: pointer; display: inline-flex; }
details.more > summary::-webkit-details-marker { display: none; }
details.more[open] > summary { margin-bottom: 10px; }
.connect { margin-top: 14px; padding: 14px; border: 1px dashed var(--line-strong); border-radius: var(--r-ctl); background: var(--kerb); }
.connect .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
.connect .row .in { flex: 1; min-width: 180px; width: auto; }
.flash { margin-bottom: 16px; }
.login { max-width: 420px; margin: 8vh auto 0; }
.login .passkey { padding-top: 6px; }
.keys { display: grid; gap: 12px; margin-top: 14px; }
.inline-form { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; margin-top: 8px; }
.inline-form .in { width: auto; flex: 1; min-width: 160px; }
`;

const SPRITE = `<svg width="0" height="0" style="position:absolute" aria-hidden="true">
<symbol id="i-key" viewBox="0 0 24 24"><circle cx="7.5" cy="15.5" r="4.5" /><path d="m10.7 12.3 9.3-9.3M17 6l3 3M14.5 8.5l2.5 2.5" /></symbol>
<symbol id="i-home" viewBox="0 0 24 24"><path d="M3 10.5 12 3l9 7.5V20a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z" /></symbol>
<symbol id="i-plug" viewBox="0 0 24 24"><path d="M9 2v6M15 2v6M6 8h12v4a6 6 0 0 1-12 0zM12 18v4" /></symbol>
<symbol id="i-laptop" viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="11" rx="1.5" /><path d="M2 19h20" /></symbol>
<symbol id="i-inbox" viewBox="0 0 24 24"><path d="M3 13h5l1.5 3h5l1.5-3h5" /><path d="M5.5 5h13L21 13v6a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1v-6z" /></symbol>
<symbol id="i-list" viewBox="0 0 24 24"><path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01" /></symbol>
<symbol id="i-mail" viewBox="0 0 24 24"><rect x="3" y="5" width="18" height="14" rx="2" /><path d="m3.5 6.5 8.5 6 8.5-6" /></symbol>
<symbol id="i-server" viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="7" rx="1.5" /><rect x="3" y="13" width="18" height="7" rx="1.5" /><path d="M7 7.5h.01M7 16.5h.01" /></symbol>
<symbol id="i-globe" viewBox="0 0 24 24"><circle cx="12" cy="12" r="9" /><path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" /></symbol>
<symbol id="i-lock" viewBox="0 0 24 24"><rect x="4.5" y="10.5" width="15" height="10" rx="2" /><path d="M8 10.5V7a4 4 0 0 1 8 0v3.5" /></symbol>
<symbol id="i-plus" viewBox="0 0 24 24"><path d="M12 5v14M5 12h14" /></symbol>
<symbol id="i-copy" viewBox="0 0 24 24"><rect x="8" y="8" width="12" height="12" rx="2" /><path d="M16 8V5a1 1 0 0 0-1-1H5a1 1 0 0 0-1 1v10a1 1 0 0 0 1 1h3" /></symbol>
<symbol id="i-back" viewBox="0 0 24 24"><path d="M15 18 9 12l6-6" /></symbol>
<symbol id="i-next" viewBox="0 0 24 24"><path d="m9 18 6-6-6-6" /></symbol>
<symbol id="i-check" viewBox="0 0 24 24"><path d="M20 6 9 17l-5-5" /></symbol>
<symbol id="i-x" viewBox="0 0 24 24"><path d="M18 6 6 18M6 6l12 12" /></symbol>
<symbol id="i-alert" viewBox="0 0 24 24"><path d="M12 3 2 20h20zM12 10v4M12 17h.01" /></symbol>
<symbol id="i-refresh" viewBox="0 0 24 24"><path d="M20 11a8 8 0 0 0-14.6-4.5L3 9M3 4v5h5M4 13a8 8 0 0 0 14.6 4.5L21 15M21 20v-5h-5" /></symbol>
<symbol id="i-bot" viewBox="0 0 24 24"><rect x="4" y="8" width="16" height="12" rx="3" /><path d="M12 4v4M9 13h.01M15 13h.01M9.5 17h5" /></symbol>
<symbol id="i-face" viewBox="0 0 24 24"><path d="M4 8V5a1 1 0 0 1 1-1h3M16 4h3a1 1 0 0 1 1 1v3M20 16v3a1 1 0 0 1-1 1h-3M8 20H5a1 1 0 0 1-1-1v-3M9 9v1.5M15 9v1.5M12 9v4h-1M9.5 16a4 4 0 0 0 5 0" /></symbol>
<symbol id="i-edit" viewBox="0 0 24 24"><path d="M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4" /></symbol>
<symbol id="i-shield" viewBox="0 0 24 24"><path d="M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6z" /><path d="m9 12 2 2 4-4" /></symbol>
</svg>`;

export const icon = (id: string) => raw(`<svg class="i"><use href="#i-${id}" /></svg>`);

export const KINDS: Record<AccountKind, { label: string; icon: string; blurb: string }> = {
  gmail: { label: 'Gmail', icon: 'mail', blurb: 'Read, draft or send email through your Google account.' },
  gdrive: { label: 'Google Drive', icon: 'list', blurb: 'Search and read Drive files; create and edit Google Docs and Sheets.' },
  mcp: { label: 'MCP server', icon: 'server', blurb: 'Notion, Linear, any remote MCP server. latchkey signs in for you.' },
  http: { label: 'API key', icon: 'globe', blurb: 'Any HTTP API. Scripts call it through latchkey; the key never leaves.' },
  secret: { label: 'Secret', icon: 'lock', blurb: 'A raw value (DB URL, SSH key). Handed out whole, every checkout logged.' },
  web: { label: 'Web site', icon: 'shield', blurb: 'Sites a client’s Chrome may open, with pages it must not (checkout, payment).' },
};

export const STATUS: Record<SliceStatus, string> = { ok: 'Connected', reconnect: 'Needs reconnect', error: 'Error', disconnected: 'Not connected' };
export const LEVEL: Record<AccessLevel, string> = { read: 'Read only', write: 'Read & write', secret: 'Secret value', custom: 'Custom' };
const LEVEL_CHIP: Record<AccessLevel, string> = { read: 'read', write: 'read + write', secret: 'secret', custom: 'custom' };
export const CONFIG_ACCESS: Record<ConfigAccess, string> = { none: 'No config access', read: 'Can read config', propose: 'Can propose changes' };

export const status = (value: SliceStatus) => html`<span class="status ${value}"><span class="dot ${value}"></span>${STATUS[value]}</span>`;
export const levelChip = (level: AccessLevel, suffix = '') => html`<span class="chip ${level}">${LEVEL_CHIP[level]}${suffix ? ` ${suffix}` : ''}</span>`;
export const kindIcon = (kind: AccountKind) => html`<span class="kicon ${kind}">${icon(KINDS[kind].icon)}</span>`;
export const avatar = (clientId: string) => html`<span class="avatar">${clientId.slice(0, 2)}</span>`;
export const worst = (list: SliceStatus[]): SliceStatus => (['error', 'reconnect', 'disconnected', 'ok'] as const).find((s) => list.includes(s)) ?? 'disconnected';

export function diffBlock(lines: DiffLine[]): Html {
  const cls = { '+': 'add', '-': 'del', ' ': 'same' } as const;
  return html`<div class="diff">${lines.map((line) => html`<div class="${cls[line.sign]}"><span>${line.sign === '-' ? '−' : line.sign}</span><span>${line.key}</span><span>${line.value}</span></div>`)}</div>`;
}

export function note(kind: 'info' | 'warn' | 'stop' | 'good', body: Html | string, iconId = kind === 'good' ? 'check' : kind === 'info' ? 'plug' : 'alert'): Html {
  return html`<div class="note ${kind === 'info' ? '' : kind}">${icon(iconId)}<span>${body}</span></div>`;
}

// JSON inside <script> must not contain "<", or a value could close the tag.
export const jsonScript = (id: string, value: unknown) => raw(`<script type="application/json" id="${id}">${JSON.stringify(value).replace(/</g, '\\u003c')}</script>`);

const TZ = 'Asia/Kolkata';
const dayKey = (date: Date) => date.toLocaleDateString('en-CA', { timeZone: TZ });
export const clock = (date: Date) => date.toLocaleTimeString('en-GB', { timeZone: TZ, hour: '2-digit', minute: '2-digit' });
export const shortDate = (date: Date) => date.toLocaleDateString('en-GB', { timeZone: TZ, day: 'numeric', month: 'short' });
export const isToday = (date: Date, now = new Date()) => dayKey(date) === dayKey(now);

export function dayLabel(date: Date, now = new Date()): string {
  if (isToday(date, now)) return 'Today';
  if (dayKey(date) === dayKey(new Date(now.getTime() - 86_400_000))) return 'Yesterday';
  return shortDate(date);
}

export function ago(date: Date | null, now = new Date()): string {
  if (!date) return 'never';
  const minutes = Math.round((now.getTime() - date.getTime()) / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes} min ago`;
  if (minutes < 24 * 60) return `${Math.round(minutes / 60)} h ago`;
  if (dayLabel(date, now) === 'Yesterday') return 'yesterday';
  if (minutes < 7 * 24 * 60) return `${Math.round(minutes / (24 * 60))} days ago`;
  return shortDate(date);
}

export type Tab = 'home' | 'accounts' | 'clients' | 'approvals' | 'activity';

const TABS: Array<[Tab, string, string, string]> = [
  ['home', 'Home', 'home', '/admin'],
  ['accounts', 'Accounts', 'plug', '/admin/accounts'],
  ['clients', 'Clients', 'laptop', '/admin/clients'],
  ['approvals', 'Approvals', 'inbox', '/admin/approvals'],
  ['activity', 'Activity', 'list', '/admin/activity'],
];

export interface Frame {
  title: string;
  tab?: Tab;
  pending?: number;
  nav?: boolean;
}

export function layout(frame: Frame, body: Html): Html {
  const nav = frame.nav ?? true;
  return html`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover" />
<meta name="color-scheme" content="dark light" />
<meta name="theme-color" content="#2C3237" />
<title>${frame.title} · latchkey</title>
<link rel="preconnect" href="https://fonts.googleapis.com" />
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin />
<link href="https://fonts.googleapis.com/css2?family=Overpass:wght@400;500;600;700;800&family=Overpass+Mono:wght@400;500;600&display=swap" rel="stylesheet" />
<style>${raw(CSS)}</style>
</head>
<body>
<header class="top">
  <div class="top-in">
    <a class="brand" href="/admin"><span class="mark">${icon('key')}</span>latchkey</a>
    ${nav
      ? html`<nav class="tabs">
          ${TABS.map(
            ([id, label, iconId, href]) =>
              html`<a class="tab" href="${href}" ${frame.tab === id ? raw('aria-current="page"') : ''}>${icon(iconId)}<span>${label}</span>${id === 'approvals' && frame.pending ? html`<span class="count">${frame.pending}</span>` : ''}</a>`,
          )}
        </nav>
        <div class="top-r">
          <a class="icon-btn" href="/admin/setup" title="Add a passkey (e.g. from your phone)" aria-label="Add a passkey">${icon('face')}</a>
          <form method="post" action="/admin/logout" class="inline"><button class="icon-btn" title="Lock (log out)" aria-label="Lock">${icon('lock')}</button></form>
        </div>`
      : ''}
  </div>
</header>
<main>${body}</main>
${raw(SPRITE)}
</body>
</html>`;
}

export const COPY_SCRIPT = raw(`<script>
document.addEventListener('click', (event) => {
  const button = event.target.closest('[data-copy]');
  if (!button) return;
  navigator.clipboard.writeText(document.getElementById(button.dataset.copy).textContent).then(() => { button.lastChild.textContent = 'Copied'; });
});
</script>`);

export const WEBAUTHN_BUNDLE = raw(`<script src="https://cdn.jsdelivr.net/npm/@simplewebauthn/browser@14.0.0/dist/bundle/index.umd.min.js" integrity="sha384-06g944bCm8L/wG3i0Q8PdB8jccE4GdpHdNCa1tJY8eMqoP3GIHGJdL6B5lD5OMGD" crossorigin="anonymous"></script>`);
