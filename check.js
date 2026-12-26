#!/usr/bin/env node
/* Full verification. Run: node check.js
   - every rule: block examples hit that rule, allow examples hit no rule
   - generated guard.py (real python) agrees with the in-browser JS evaluation
   - settings.json is valid and scoped correctly
   - fail-closed on bad input, log mode, install.sh in a temp dir, custom rules
   Also writes guard.py + cases.json (the committed example output) and runs test_guard.py. */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');
const GB = require('./rules.js');

let failures = 0, passes = 0;
function ok(cond, msg) { if (cond) { passes++; } else { failures++; console.log('FAIL:', msg); } }

const ALL = { on: GB.PRESETS.strict, custom: [], scope: 'project', log: false };
const rules = GB.activeRules(ALL);

// 0. structure
const seen = new Set();
GB.RULES.forEach(r => {
  ok(!seen.has(r.id), 'duplicate id ' + r.id); seen.add(r.id);
  ok(r.block.length >= 2 && r.allow.length >= 1, 'examples missing for ' + r.id);
  ok(GB.CATEGORIES.some(c => c.id === r.cat), 'bad category ' + r.id);
});
ok(GB.PRESETS.essential.every(i => GB.PRESETS.recommended.includes(i)), 'essential subset of recommended');
ok(GB.PRESETS.recommended.every(i => GB.PRESETS.strict.includes(i)), 'recommended subset of strict');
ok(GB.PRESETS.essential.length < GB.PRESETS.recommended.length && GB.PRESETS.recommended.length < GB.PRESETS.strict.length, 'presets are distinct sizes');

// 1. JS evaluation of examples
const blockCases = [], allowCases = [];
GB.RULES.forEach(r => {
  r.block.forEach(c => { ok(GB.matches(r, c), `JS: "${c}" should hit rule ${r.id}`); blockCases.push(c); });
  r.allow.forEach(c => { ok(GB.evaluate(c, rules) === null, `JS: "${c}" should be allowed by every rule (hit ${(GB.evaluate(c, rules) || {}).id})`); allowCases.push(c); });
});
const extraAllow = ['ls -la', 'git status', 'git diff HEAD', 'npm test', 'python3 -m pytest', 'cat README.md', 'git log --oneline', 'git add -A', 'git commit -m "fix"', 'mkdir -p build', 'cp a.txt b.txt', 'echo done'];
extraAllow.forEach(c => { ok(GB.evaluate(c, rules) === null, `JS: extra allow "${c}" hit ${(GB.evaluate(c, rules) || {}).id}`); allowCases.push(c); });

// 2. real python
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gb-'));
const guardPath = path.join(tmp, 'guard.py');
fs.writeFileSync(guardPath, GB.buildGuard(ALL));
function runGuard(gp, stdin, env) {
  return spawnSync('python3', ['-I', gp], { input: stdin, encoding: 'utf8', env: Object.assign({}, process.env, env || {}) });
}
function verdict(gp, cmd, env) { return runGuard(gp, JSON.stringify({ tool_name: 'Bash', tool_input: { command: cmd } }), env).status; }
blockCases.concat(allowCases).forEach(c => {
  const js = GB.evaluate(c, rules) ? 2 : 0;
  const py = verdict(guardPath, c);
  ok(py === js, `parity: "${c}" js=${js} python=${py}`);
});
blockCases.forEach(c => ok(verdict(guardPath, c) === 2, `python should block "${c}"`));
allowCases.forEach(c => ok(verdict(guardPath, c) === 0, `python should allow "${c}"`));

// 3. fail closed + tolerant input
ok(runGuard(guardPath, 'not json').status === 2, 'bad JSON blocks');
ok(runGuard(guardPath, '[1,2]').status === 2, 'non-object JSON blocks');
ok(runGuard(guardPath, '{}').status === 0, 'no tool_input allows');
ok(runGuard(guardPath, JSON.stringify({ tool_input: { file_path: 'x' } })).status === 0, 'non-Bash input allows');
const msg = runGuard(guardPath, JSON.stringify({ tool_input: { command: 'rm -rf x' } })).stderr;
ok(/guard rule 'rm'/.test(msg) && /safer step/.test(msg), 'stderr explains the block: ' + msg.trim());

// 4. settings
['project', 'global'].forEach(scope => {
  const st = Object.assign({}, ALL, { scope });
  const txt = GB.buildSettingsText(st);
  let j; try { j = JSON.parse(txt); } catch (e) { ok(false, 'settings JSON invalid ' + scope); return; }
  const deny = j.permissions.deny;
  ok(new Set(deny).size === deny.length, 'deny has no duplicates');
  ok(deny.every(d => /^(Bash|Read|Edit|Write)\(.+\)$/.test(d)), 'deny entry shape ' + scope);
  ok(deny.some(d => d.startsWith('Edit(' + (scope === 'global' ? '~/.claude' : './.claude') + '/hooks')), 'seal path matches scope ' + scope);
  ok(!/\{claude\}/.test(txt), 'placeholder resolved');
  const h = j.hooks.PreToolUse[0];
  ok(h.matcher === 'Bash' && h.hooks[0].type === 'command', 'hook shape');
  ok(h.hooks[0].command.includes(scope === 'global' ? '$HOME/.claude/hooks/guard.py' : '$CLAUDE_PROJECT_DIR/.claude/hooks/guard.py'), 'hook path ' + scope);
});
const none = JSON.parse(GB.buildSettingsText({ on: [], custom: [], scope: 'project', log: false }));
ok(!none.permissions && none.hooks, 'no rules -> no deny block, hook still present');
ok(!GB.buildGuard({ on: [], custom: [], scope: 'project' }).includes('(r"'), 'no rules -> empty RULES');
const emptyGuard = path.join(tmp, 'empty.py');
fs.writeFileSync(emptyGuard, GB.buildGuard({ on: [], custom: [], scope: 'project', log: false }));
ok(verdict(emptyGuard, 'rm -rf /') === 0, 'empty rule set allows (and python parses)');

// 5. log mode
const proj = fs.mkdtempSync(path.join(os.tmpdir(), 'gb-proj-'));
const logGuard = path.join(tmp, 'log.py');
fs.writeFileSync(logGuard, GB.buildGuard(Object.assign({}, ALL, { log: true })));
ok(verdict(logGuard, 'ls -la', { CLAUDE_PROJECT_DIR: proj }) === 0, 'log mode allows');
ok(!fs.existsSync(path.join(proj, '.claude', 'guard.log')), 'allow writes no log');
ok(verdict(logGuard, 'git push --force', { CLAUDE_PROJECT_DIR: proj }) === 2, 'log mode blocks');
const logLine = JSON.parse(fs.readFileSync(path.join(proj, '.claude', 'guard.log'), 'utf8').trim());
ok(logLine.rule === 'push' && logLine.command === 'git push --force' && /^\d{4}-/.test(logLine.ts), 'log line content');
const ro = fs.mkdtempSync(path.join(os.tmpdir(), 'gb-ro-')); fs.writeFileSync(path.join(ro, '.claude'), 'file blocks dir');
const r = runGuard(logGuard, JSON.stringify({ tool_input: { command: 'rm -rf x' } }), { CLAUDE_PROJECT_DIR: ro });
ok(r.status === 2 && /could not write/.test(r.stderr), 'log failure still blocks and says so');

// 6. custom rules
ok(GB.validateCustom('') !== '', 'empty custom rejected');
ok(GB.validateCustom('(') !== '', 'invalid regex rejected');
ok(GB.validateCustom('.*') !== '', 'match-all rejected');
ok(GB.validateCustom('git') !== '', 'matches harmless rejected');
ok(GB.validateCustom('(?<n>a)') !== '', 'named group rejected');
ok(GB.validateCustom('a"b\'c') !== '', 'both quotes rejected');
ok(GB.validateCustom('abc\\') !== '', 'trailing backslash rejected');
ok(GB.validateCustom('\\bshutdown\\b') === '', 'good custom accepted');
ok(GB.validateCustom('a"b') === '', 'single quote type accepted');
const custom = [{ id: 'custom-1', label: 'No shutdown', py: '\\bshutdown\\b' }, { id: 'custom-2', label: 'Quote "rule"', py: 'echo "boom"' }];
const cg = path.join(tmp, 'custom.py');
fs.writeFileSync(cg, GB.buildGuard({ on: ['rm'], custom, scope: 'project', log: false }));
ok(verdict(cg, 'sudo shutdown now') === 2, 'custom rule blocks in python');
ok(verdict(cg, 'echo "boom"') === 2, 'custom rule with quote works in python');
ok(verdict(cg, 'ls') === 0, 'custom rules allow normal');
ok(GB.evaluate('shutdown', GB.activeRules({ on: [], custom })).id === 'custom-1', 'custom rule in JS');

// 7. install.sh
function installIn(dir, state) {
  const sh = path.join(dir, 'install.sh');
  fs.writeFileSync(sh, GB.buildInstall(state));
  return spawnSync('bash', [sh], { cwd: dir, encoding: 'utf8', env: Object.assign({}, process.env, { HOME: dir }) });
}
const inst = fs.mkdtempSync(path.join(os.tmpdir(), 'gb-inst-'));
let res = installIn(inst, ALL);
ok(res.status === 0, 'install.sh runs: ' + res.stderr);
ok(fs.existsSync(path.join(inst, '.claude/hooks/guard.py')) && fs.existsSync(path.join(inst, '.claude/settings.json')), 'install writes both files');
ok(fs.readFileSync(path.join(inst, '.claude/hooks/guard.py'), 'utf8') === GB.buildGuard(ALL), 'installed guard.py identical to the preview');
ok(fs.readFileSync(path.join(inst, '.claude/settings.json'), 'utf8') === GB.buildSettingsText(ALL), 'installed settings identical to the preview');
ok(verdict(path.join(inst, '.claude/hooks/guard.py'), 'git reset --hard') === 2, 'installed guard blocks');
fs.writeFileSync(path.join(inst, '.claude/settings.json'), '{"mine": true}\n');
res = installIn(inst, ALL);
ok(res.status === 0 && /left untouched/.test(res.stdout), 're-run does not overwrite settings');
ok(fs.readFileSync(path.join(inst, '.claude/settings.json'), 'utf8') === '{"mine": true}\n', 'existing settings.json preserved');
ok(fs.existsSync(path.join(inst, '.claude/settings.guard.json')), 'settings.guard.json written beside it');
const ginst = fs.mkdtempSync(path.join(os.tmpdir(), 'gb-ginst-'));
res = installIn(ginst, Object.assign({}, ALL, { scope: 'global' }));
ok(res.status === 0 && fs.existsSync(path.join(ginst, '.claude/hooks/guard.py')), 'global install goes to $HOME/.claude');

// 8. policy
const pol = GB.buildPolicy(ALL);
ok(pol.includes('Recursive delete') && pol.includes('What this does not cover') && !/\[.*\]\(|TODO|placeholder/i.test(pol), 'policy content');
ok(GB.buildPolicy({ on: [], custom: [], log: false }).includes('No rules are selected yet'), 'empty policy says so');

// 9. write committed outputs, run python test file
fs.writeFileSync(path.join(__dirname, 'guard.py'), GB.buildGuard({ on: GB.PRESETS.recommended, custom: [], scope: 'project', log: false }));
fs.writeFileSync(path.join(__dirname, 'cases.json'), JSON.stringify({
  block: GB.RULES.filter(r => GB.PRESETS.recommended.includes(r.id)).flatMap(r => r.block),
  allow: GB.RULES.flatMap(r => r.allow).concat(extraAllow).concat(GB.RULES.filter(r => !GB.PRESETS.recommended.includes(r.id)).flatMap(r => r.block))
}, null, 1) + '\n');
const t = spawnSync('python3', ['test_guard.py'], { cwd: __dirname, encoding: 'utf8' });
console.log(t.stdout.trim());
ok(t.status === 0, 'test_guard.py passes: ' + t.stdout + t.stderr);

console.log(`${passes} checks passed, ${failures} failed`);
process.exit(failures ? 1 : 0);
