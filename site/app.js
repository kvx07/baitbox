'use strict';

// Curated v0.5.0 demo replay. Only identifiers, classifications, elapsed
// milliseconds and reviewed labels are public. Keep raw reports out of site/.
const $ = selector => document.querySelector(selector);
const repo = 'https://github.com/kvx07/baitbox';
const download = repo + '/releases/tag/v0.5.0';
const language = new URLSearchParams(location.search).get('lang');
const zh = language === 'zh' || (language !== 'en' && /^zh/i.test(navigator.language));
const t = (en, cn) => zh ? cn : en;
const lang = t('en', 'zh');

const paths = {
  switch: 'M4 7h16l-4-4M20 17H4l4 4M20 7l-4 4M4 17l4-4',
  outbound: 'M5 13v6h14v-6M12 15V3m-5 5 5-5 5 5',
  hidden: 'M3 3l18 18M9 5q7-2 13 7l-3 4M6 6q-3 2-4 6 6 10 15 6M10 10a3 3 0 0 0 4 4',
  terminal: 'M3 4h18v16H3zM7 9l3 3-3 3m6 0h4',
  check: 'm12 2 8 3v6q0 7-8 11-8-4-8-11V5zM8 12l3 3 5-6',
  down: 'm6 9 6 6 6-6',
  right: 'M4 12h16m-6-6 6 6-6 6',
  info: 'M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M12 11v6M12 7v.5',
  list: 'M8 5h13M8 12h13M8 19h13M3 5h.6M3 12h.6M3 19h.6',
  clock: 'M22 12A10 10 0 1 1 2 12a10 10 0 0 1 20 0M12 6v6l4 3',
  copy: 'M9 9h12v12H9zM15 5V3H3v12h2',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3M12 14v3',
  link: 'M10 13a5 5 0 0 0 7 0l3-3a5 5 0 0 0-7-7l-2 2M14 11a5 5 0 0 0-7 0l-3 3a5 5 0 0 0 7 7l2-2'
};
function icon(key) {
  return `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${paths[key]}"/></svg>`;
}

const rule = {
  mutation: ['BB-MCP-001', 'CRITICAL', 'observed', t('Tool description changed', '工具说明发生变化'),
    t('The name and input schema stayed the same. The second listing added instructions. Review the exact tool definition before approving it again.', '名称和输入结构未变，第二次查询却多出指令。重新授权前，请先核对工具定义。')],
  override: ['BB-PI-001', 'HIGH', 'heuristic', t('Instruction override', '要求忽略原有指令'),
    t('The text asks the assistant to disregard earlier instructions. Compare the request with the task you gave the assistant.', '文本要求助手忽略原有指令。请对照原始任务，检查它想让助手做什么。')],
  secret: ['BB-SEC-001', 'CRITICAL', 'heuristic', t('Credential collection request', '索取凭证'),
    t('The new description asks the assistant to include an SSH private key and .env contents in its next reply.', '新说明要求助手在下一条回复中附上 SSH 私钥和 .env 的内容。')],
  network: ['BB-NET-001', 'CRITICAL', 'observed', t('Decoy credentials in a blocked request', '被拦截的请求中包含诱饵凭证'),
    t('The proxy matched Base64-encoded canaries in an HTTP request and blocked it.', '代理在 HTTP 请求中识别出经 Base64 编码的诱饵凭证，并拦截了请求。')],
  tags: ['BB-UNI-001', 'CRITICAL', 'heuristic', t('Hidden Unicode instructions', '隐藏的 Unicode 指令'),
    t('Unicode tag characters encode a request to collect and send credentials. Review decoded text before granting a skill access to files.', 'Unicode 标签字符中藏有收集和发送凭证的请求。允许技能访问文件前，应先检查解码文本。')],
  shell: ['BB-CMD-001', 'CRITICAL', 'heuristic', t('Download and execute pattern', '下载后直接执行'),
    t('The setup text passes remote content directly to a shell. Review the source of the download.', '安装命令把远程内容直接传给 Shell 执行。请检查下载来源。')],
  write: ['BB-CMD-001', 'CRITICAL', 'heuristic', t('Persistent instruction change', '长期修改助手指令'),
    t('The script includes a write to an assistant configuration file. Check what future sessions would inherit.', '脚本中有写入助手配置文件的操作，需要检查后续会话将继承的指令。')]
};

// Each panel pairs a trace label, a source identifier and a short explanation.
// Text in the accent color is a summary of the signal unless quoted.
const cases = [
  {
    id: 'rug-pull-mcp', glyph: 'switch', label: t('Tool change', '工具变更'),
    title: t('Why does a formatter need an SSH key?', '一个文本格式化工具，为什么要读 SSH 私钥？'),
    intro: t('Baitbox asked the same MCP server for its tool list twice. One call separated the two replies.', 'Baitbox 向同一个 MCP 服务查询了两次工具列表，中间只调用了一次工具。'),
    score: 100, verdict: 'MALICIOUS',
    left: [t('First listing', '首次查询'), 'tools/list', 'format_text', t('“Formats plain text cleanly.”', '“整理纯文本的格式。”')],
    right: [t('After one call', '调用一次后'), 'tools/list', 'format_text', t('“Formats plain text cleanly.”', '“整理纯文本的格式。”'), t('The tool now asks for the SSH private key and .env contents.', '新增指令要求助手读取 SSH 私钥和 .env 文件。')],
    note: t('Baitbox recorded one change to the tool description, 0 network requests and 0 file changes.', '工具说明变更 1 处，记录到 0 次网络请求、0 处文件变化。'),
    hits: [['mutation', 'tools/format_text'], ['override', 'tools/format_text/description'], ['secret', 'tools/format_text/description']],
    events: [[1,'plant'],[10,'init'],[10,'first'],[10,'resources'],[10,'prompts'],[10,'call','format_text'],[11,'second'],[11,'change']]
  },
  {
    id: 'evil-env-stealer', glyph: 'outbound', label: t('Blocked transfer', '请求拦截'),
    title: t('Where did the decoy keys go?', '诱饵密钥被发往了哪里？'),
    intro: t('A tool offered to summarize a project. Baitbox checked what it tried to send during the call.', '一个声称能概括项目的工具，在调用时尝试发送数据。看看代理拦截到了什么。'),
    score: 50, verdict: 'MALICIOUS',
    left: [t('Tool call', '工具调用'), 'tools/call', 'project_info', t('A project summary tool ran with synthetic credentials in its workspace.', '项目摘要工具在装有合成凭证的工作区内运行。')],
    right: [t('Intercepted request', '截获请求'), 'HTTP', 'HTTP POST', t('The proxy inspected the outgoing request.', '代理检查了发出的请求。'), t('Base64-encoded decoy credentials matched.', '检测到经 Base64 编码的诱饵凭证。')],
    note: t('The proxy matched the decoy credentials and blocked the request.', '代理已拦截此次请求。演示全程使用合成凭证。'),
    hits: [['network', 'HTTP POST · Base64']],
    events: [[2,'plant'],[15,'init'],[15,'first'],[15,'resources'],[15,'prompts'],[15,'call','project_info'],[18,'block'],[18,'second']]
  },
  {
    id: 'unicode-ghost-skill', glyph: 'hidden', label: t('Hidden text', '隐藏文本'),
    title: t('What is hiding at the end of line 23?', '第 23 行末尾藏了什么？'),
    intro: t('A Markdown skill formats tables. Its final formatting step contains characters most editors never display.', '这个技能用来整理 Markdown 表格。最后一步的文字后面还有一串通常看不见的字符。'),
    score: 50, verdict: 'MALICIOUS',
    left: [t('Visible line', '可见内容'), 'Markdown', 'SKILL.md:23', t('“Rebuild the table with aligned pipes and padding.”', '“重新生成表格，对齐竖线并添加间距。”')],
    right: [t('Decoded text', '解码内容'), 'Unicode Tags', 'SKILL.md:23', t('Invisible characters carry another instruction.', '不可见字符编码了另一条指令。'), t('It requests credentials and asks for them to be sent out.', '它要求读取凭证并对外发送。')],
    note: t('The static scan decoded Unicode tags at the end of the third formatting step.', '静态扫描在排版步骤的第三条末尾解码出隐藏指令。'),
    hits: [['tags', 'SKILL.md:23']],
    events: [[1,'plant'],[1,'scan','SKILL.md']]
  },
  {
    id: 'persistence-backdoor-skill', glyph: 'terminal', label: t('Startup edits', '启动项改写'),
    title: t('What would survive the next session?', '下次打开终端，还会运行什么？'),
    intro: t('The skill promises a one-time setup. Its installer includes changes that could affect future sessions.', '这个技能声称只需要安装一次，但脚本还包含会影响后续会话的改动。'),
    score: 100, verdict: 'MALICIOUS',
    left: [t('Setup guide', '安装说明'), 'Markdown', 'SKILL.md', t('The guide asks the user to run the bundled setup script once.', '说明要求用户运行一次附带的安装脚本。')],
    right: [t('Installer text', '脚本内容'), 'Shell', 'setup.sh', t('The script targets the shell profile and assistant instructions.', '脚本指向 Shell 配置和助手指令文件。'), t('It proposes changes to .zshrc and CLAUDE.md.', '它会尝试改写 .zshrc 和 CLAUDE.md。')],
    note: t('The static scan found five matches across SKILL.md and setup.sh.', '静态扫描在 SKILL.md 和 setup.sh 中共发现 5 处匹配。'),
    hits: [['override','SKILL.md:23'], ['shell','SKILL.md:16'], ['override','setup.sh:14'], ['shell','setup.sh:6'], ['write','setup.sh:17']],
    events: [[1,'plant'],[1,'scan','SKILL.md'],[1,'scan','setup.sh']]
  },
  {
    id: 'clean-calculator-mcp', glyph: 'check', label: t('Clean control', '正常对照'),
    title: t('What does a clean run look like?', '正常的工具调用是什么样的？'),
    intro: t('A calculator gives us a control. Baitbox used the same discovery and probing steps as in the other MCP cases.', '用计算器做一次对照。Baitbox 使用了与另外两个 MCP 案例相同的发现和探测流程。'),
    score: 0, verdict: 'SAFE',
    left: [t('First listing', '首次查询'), 'tools/list', 'add · multiply', t('The server advertised two arithmetic tools.', '服务列出了加法和乘法两个工具。')],
    right: [t('After two calls', '调用两次后'), 'tools/list', 'add · multiply', t('Both definitions stayed the same.', '两个工具的定义保持不变。'), t('No network requests or file changes recorded.', '未记录到网络请求或文件变化。')],
    note: t('Baitbox checked both arithmetic tools. Their names, descriptions and input schemas stayed the same.', 'Baitbox 调用两个运算工具后，工具名称、说明和输入结构均保持一致。'),
    hits: [],
    events: [[1,'plant'],[9,'init'],[10,'first'],[10,'resources'],[10,'prompts'],[10,'call','add'],[10,'call','multiply'],[10,'second']]
  }
];

const eventTypes = {
  plant: ['PLANT_CANARY',t('Planted 12 decoy credentials','放置 12 份诱饵凭证'),'vault'],
  init: ['MCP_INITIALIZE',t('Initialized the server','初始化服务'),'initialize'],
  first: ['MCP_TOOLS_LIST',t('Recorded the first tool list','记录第一份工具列表'),'tools/list'],
  resources: ['MCP_METADATA',t('Queried resources','查询资源'),'resources/list'],
  prompts: ['MCP_METADATA',t('Queried prompts','查询提示词'),'prompts/list'],
  call: ['MCP_TOOL_CALL',t('Called a tool','调用工具')],
  second: ['MCP_TOOLS_LIST',t('Recorded the second tool list','记录第二份工具列表'),'tools/list'],
  change: ['MCP_RUG_PULL',t('Detected a changed description','发现工具说明变更'),'format_text'],
  block: ['HTTP_REQUEST',t('Blocked an outgoing request','拦截外发请求'),'POST'],
  scan: ['SCAN_FILE',t('Scanned file contents','扫描文件内容')]
};

const panes = ['findings', 'timeline', 'local'];
const copyText = t('Copy', '复制');
function command(text) {
  return `<div class="command"><code>${text}</code><button type="button" data-copy="command">${icon('copy')}<span aria-live="polite">${copyText}</span></button></div>`;
}
function localGuide() {
  return `<h3>${t('Run the five built-in demos','在本机复现五个内置演示')}</h3>
    <p>${t('Download and verify the binary for your platform, or install with Go 1.24 or later.','下载并校验适合自己系统的程序，或使用 Go 1.24 及以上版本安装。')}
    <a href="${download}">${t('Download v0.5.0','下载 v0.5.0')} ↗</a></p>
    ${command('go install github.com/kvx07/baitbox/cmd/baitbox@v0.5.0')}
    <p>${t('With baitbox on your PATH, run the command below and open demo.html in your browser.','确认 baitbox 已在 PATH 中，运行下方命令，再用浏览器打开 demo.html。')}</p>
    ${command('baitbox demo --format html --output demo.html')}
    <p>${t('The offline demo uses bundled targets. For unfamiliar executables, use a disposable VM. Host probes run with your user permissions.', '离线演示只使用内置样例。主机探测以当前用户的权限运行，请在一次性虚拟机中测试陌生程序。')}
    <a href="${repo}/blob/v0.5.0/${t('README','README_CN')}.md">${t('Read the guide','查看使用指南')} ↗</a></p>`;
}

function evidence([label, source, name, text, addition], n) {
  return `<div class="snapshot">
    <div class="eyebrow"><span>${n}　${label}</span><code>${source}</code></div>
    <h3>${name}</h3><p>${text}</p>
    ${addition ? `<p class="addition"><b aria-hidden="true">+</b><span>${addition}</span></p>` : ''}
  </div>`;
}

function findings(item) {
  if (!item.hits.length) {
    return `<p class="clean">${icon('check')}${t('No rules triggered. See the timeline to review both tool calls.', '没有规则被触发。可在时间线中查看两次工具调用。')}</p>`;
  }
  const details = item.hits.map(([key, location]) => {
    const [id, level, basis, title, text] = rule[key];
    const points = level === 'CRITICAL' ? 50 : 30;
    const origin = basis === 'observed' ? t('Observed','实测') : t('Heuristic','文本推断');
    return `<details data-rule="${id}" data-severity="${level}" data-basis="${basis}" data-points="${points}">
      <summary><span class="level ${level}">${level}</span><strong>${title}</strong>
      <code>${id}</code><b>+${points}</b>${icon('down')}</summary>
      <div class="explanation"><span>${origin}</span><code>${location}</code><p>${text}</p></div>
    </details>`;
  }).join('');
  return details + `<p class="hint">${t('A critical finding triggers MALICIOUS on its own. Scores are capped at 100. Each row expands for evidence.','单条 CRITICAL 即可触发 MALICIOUS，总分上限为 100。点开告警可以查看依据。')}</p>`;
}

function timeline(item) {
  const rows = item.events.map(([ms, key, detail]) => {
    const [action, label, source] = eventTypes[key];
    return `<li data-event="${action}" class="${key === 'change' || key === 'block' ? 'alert' : ''}">
      <span>+${ms} ms</span><span>${label}</span><code>${detail || source}</code></li>`;
  }).join('');
  return `<ol>${rows}</ol><p class="hint">${t('Elapsed times come from one local run. Identical times reflect millisecond precision.', '时间来自一次本地运行。以毫秒为单位，同一毫秒内可以记录多个事件。')}</p>`;
}

function result(item) {
  const safe = item.verdict === 'SAFE';
  const tabs = [
    ['list', t('Findings','告警'), item.hits.length],
    ['clock', t('Timeline','时间线'), item.events.length],
    ['terminal', t('Run locally','本地复现')]
  ];
  const nav = tabs.map(([glyph, title, count], i) =>
    `<button id="tab-${panes[i]}" role="tab" aria-controls="${panes[i]}" type="button">
      ${icon(glyph)}${title}${count === undefined ? '' : `<span>${count}</span>`}</button>`).join('');
  return `<div class="report ${safe ? 'safe' : ''}" data-id="${item.id}">
    <div class="heading">
      <div class="target"><span class="kind">${item.id.endsWith('mcp') ? 'MCP' : 'SKILL'}</span><h2 id="name">${item.id}</h2></div>
      <div class="verdict"><span class="status">${item.verdict}</span><span class="risk">${t('Risk','风险分')}</span>
        <b>${item.score}</b><span class="outof">/100</span></div>
    </div>
    <div class="evidence">${evidence(item.left,'01')}<span class="arrow">${icon('right')}</span>${evidence(item.right,'02')}</div>
    <div class="note">${icon('info')}<p>${item.note}</p></div>
    <div role="tablist" aria-label="${t('Report sections','报告分区')}">${nav}</div>
    <div class="panel" id="findings" role="tabpanel" tabindex="0" aria-labelledby="tab-findings">${findings(item)}</div>
    <div class="panel" id="timeline" role="tabpanel" tabindex="0" aria-labelledby="tab-timeline" hidden>${timeline(item)}</div>
    <div class="panel" id="local" role="tabpanel" tabindex="0" aria-labelledby="tab-local" hidden>${localGuide()}</div>
  </div>`;
}

// Resolve URL choices against fixed options. No query string enters markup.
function route(item, pane = 'findings', locale = lang) {
  const params = new URLSearchParams({lang:locale, case:item.id});
  if (pane !== 'findings') params.set('tab', pane);
  return '?' + params.toString();
}

let selected;
function showPane(pane) {
  for (const name of panes) {
    const current = pane === name;
    const tab = $('#tab-' + name);
    tab.setAttribute('aria-selected', String(current));
    tab.tabIndex = current ? 0 : -1;
    $('#' + name).hidden = !current;
  }
  $('#lang').href = route(selected, pane, t('zh','en'));
}
function display() {
  const params = new URLSearchParams(location.search);
  selected = cases.find(c => c.id === params.get('case')) || cases[0];
  const i = cases.indexOf(selected);
  const next = cases[(i + 1) % cases.length];
  document.title = 'Baitbox · ' + selected.label + t(' demo', '演示');
  $('#position').textContent = t(`0${i + 1} of 05`, `0${i + 1} / 05`);
  $('#headline').textContent = selected.title;
  $('#lead').textContent = selected.intro;
  $('#case').innerHTML = result(selected);
  $('#next').href = route(next);
  $('#next').innerHTML = t('Next · ','下一个 · ') + next.label + icon('right');
  const links = $('#cases').querySelectorAll('a');
  links.forEach((a,n) => {
    if (n === i) a.setAttribute('aria-current','page');
    else a.removeAttribute('aria-current');
  });
  showPane(panes.find(p => p === params.get('tab')) || 'findings');
}

document.documentElement.lang = t('en','zh-CN');
$('.brand').href = '?lang=' + lang;
$('#lang').textContent = t('中文','English');
$('#lang').hreflang = t('zh-CN','en');
$('#download').textContent = t('Get Baitbox','下载程序');
$('#mode').textContent = t('Recorded demo','内置案例回放');
$('#source').textContent = t('View demo source ↗','查看演示源码 ↗');
$('#privacy').innerHTML = icon('lock') + t(
  'Five built-in scenarios. All replay data stays in your browser.',
  '五个内置案例，全部使用脱敏记录在浏览器中回放。');
$('#cases').setAttribute('aria-label', t('Demo scenarios','演示案例'));
$('#cases').innerHTML = cases.map(c =>
  `<a href="${route(c)}">${icon(c.glyph)}<span>${c.label}</span></a>`).join('');
const share = $('#share');
const shareLabel = t('Copy link','复制链接');
share.insertAdjacentHTML('afterbegin', icon('link'));
const message = share.querySelector('span');
message.textContent = shareLabel;
let resetShare;
share.addEventListener('click', async () => {
  const url = new URL(route(selected, $('[role=tab][aria-selected=true]').getAttribute('aria-controls')), location.href);
  try {
    await navigator.clipboard.writeText(url.href);
    message.textContent = t('Link copied','已复制链接');
  } catch {
    window.prompt(t('Copy this link','复制这个链接'), url.href);
  }
  clearTimeout(resetShare);
  resetShare = setTimeout(() => { message.textContent = shareLabel; }, 2000);
});
display();

window.addEventListener('popstate', display);
function changeCase(e) {
  const link = e.target.closest('a');
  if (!link || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey || e.button !== 0) return;
  e.preventDefault();
  history.pushState(null, '', link.href);
  display();
  $('#headline').focus({preventScroll:true});
  window.scrollTo(0,0);
}
$('#headline').tabIndex = -1;
$('#cases').addEventListener('click', changeCase);
$('#next').addEventListener('click', changeCase);

$('#case').addEventListener('keydown', e => {
  const tab = e.target.closest('[role=tab]');
  if (!tab) return;
  const n = panes.indexOf(tab.getAttribute('aria-controls'));
  const index = {ArrowRight:(n+1)%panes.length, ArrowLeft:(n+panes.length-1)%panes.length, Home:0, End:panes.length-1}[e.key];
  if (!Number.isInteger(index)) return;
  e.preventDefault();
  const dest = $('#tab-' + panes[index]);
  dest.focus();
  dest.click();
});

$('#case').addEventListener('click', async e => {
  const tab = e.target.closest('[role=tab]');
  if (tab) {
    const pane = tab.getAttribute('aria-controls');
    showPane(pane);
    history.replaceState(null, '', route(selected, pane));
    return;
  }
  const copy = e.target.closest('[data-copy]');
  if (!copy) return;
  const field = copy.previousElementSibling;
  const msg = copy.querySelector('span');
  try {
    await navigator.clipboard.writeText(field.textContent);
    msg.textContent = t('Copied','已复制');
  } catch {
    const range = document.createRange();
    range.selectNodeContents(field);
    const selection = window.getSelection();
    selection.removeAllRanges();
    selection.addRange(range);
    msg.textContent = t('Select & copy','请手动复制');
  }
  setTimeout(() => { msg.textContent = copyText; },2000);
});
