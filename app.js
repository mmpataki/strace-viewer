/* ==========================================================================
   strace Viewer — single-file app logic
   Parses strace output, builds a process/thread hierarchy, and shows syscalls.
   ========================================================================== */

// ---------------------------------------------------------------------------
// 1. STRACE PARSER
// ---------------------------------------------------------------------------

/**
 * Parse a raw strace output string.
 *
 * Supported formats:
 *   - strace -f  (prefixed with PID)
 *   - strace -ff (separate files merged, or single-PID file)
 *   - strace -T  (duration in angle brackets)
 *   - strace -t/-tt/-ttt (timestamps)
 *   - strace -y  (fd path annotation)
 *   - Unfinished / resumed lines
 *
 * Returns: { tasks: Map<pid, TaskInfo>, rootPids: number[] }
 *   TaskInfo = { pid, ppid, comm, isThread, syscalls: SyscallEntry[] }
 *   SyscallEntry = { idx, timestamp, name, args, result, duration, raw }
 */
function parseStrace(text) {
  const lines = text.split('\n');

  // Map pid -> { pid, ppid, comm, isThread, syscalls }
  const tasks = new Map();
  // Track unfinished calls:  pid -> partial line
  const unfinished = new Map();
  // Track clone/fork parent-child: child -> parent
  const parentOf = new Map();
  // Track if child was created via clone with CLONE_THREAD
  const threadFlags = new Map();

  // Ensure a task entry exists
  function ensureTask(pid) {
    if (!tasks.has(pid)) {
      tasks.set(pid, {
        pid,
        ppid: null,
        comm: null,
        execPath: null,
        threadName: null,
        isThread: false,
        syscalls: [],
      });
    }
    return tasks.get(pid);
  }

  // ---- Regex arsenal ----

  // Line that starts with optional PID:  "[pid 12345] ..."  or  "12345  ..."
  const rePidPrefix = /^(?:\[pid\s+(\d+)\]\s+|(\d+)\s+)/;

  // Timestamp patterns (strace -t / -tt / -ttt)
  const reTimestamp = /^(\d{1,2}:\d{2}:\d{2}(?:\.\d+)?|\d+\.\d+)\s+/;

  // Syscall line:  name(args) = result  <duration>
  const reSyscall = /^(\w+)\((.*)?\)\s*=\s*(.+?)(?:\s+<([\d.]+)>)?\s*$/;

  // Unfinished:  name(args <unfinished ...>
  const reUnfinished = /^(\w+)\((.*)<unfinished \.\.\.>\s*$/;

  // Resumed:  <... name resumed>rest) = result <dur>
  const reResumed = /^<\.\.\.\s+(\w+)\s+resumed>\s*(.*)$/;

  // Signal line:  --- SIGFOO {si_signo=...} ---
  const reSignal = /^---\s+(\w+)\s+\{(.+)\}\s+---/;

  // Exit line:  +++ exited with 0 +++  or  +++ killed by SIGx +++
  const reExit = /^\+\+\+\s+(exited|killed)/;

  for (let raw of lines) {
    raw = raw.trimEnd();
    if (!raw || raw.startsWith('#')) continue;

    let pid = 0;
    let line = raw;

    // Extract PID prefix
    const mPid = rePidPrefix.exec(line);
    if (mPid) {
      pid = parseInt(mPid[1] || mPid[2], 10);
      line = line.slice(mPid[0].length);
    }

    // Extract timestamp
    let timestamp = '';
    const mTs = reTimestamp.exec(line);
    if (mTs) {
      timestamp = mTs[1];
      line = line.slice(mTs[0].length);
    }

    const task = ensureTask(pid);

    // ---- Signal ----
    if (reSignal.test(line)) {
      const ms = reSignal.exec(line);
      task.syscalls.push({
        idx: task.syscalls.length + 1,
        timestamp,
        name: ms[1],
        args: ms[2],
        result: '---',
        duration: '',
        raw,
      });
      continue;
    }

    // ---- Exit / kill ----
    if (reExit.test(line)) {
      task.syscalls.push({
        idx: task.syscalls.length + 1,
        timestamp,
        name: line,
        args: '',
        result: '',
        duration: '',
        raw,
      });
      continue;
    }

    // ---- Unfinished ----
    const mUn = reUnfinished.exec(line);
    if (mUn) {
      unfinished.set(pid, { timestamp, name: mUn[1], argsPart: mUn[2], raw });
      continue;
    }

    // ---- Resumed ----
    const mRes = reResumed.exec(line);
    if (mRes) {
      const prev = unfinished.get(pid);
      if (prev) {
        unfinished.delete(pid);
        // Reconstruct full line
        const fullLine = prev.name + '(' + prev.argsPart + mRes[2];
        const mSc = reSyscall.exec(fullLine);
        if (mSc) {
          const entry = {
            idx: task.syscalls.length + 1,
            timestamp: prev.timestamp || timestamp,
            name: mSc[1],
            args: mSc[2] || '',
            result: mSc[3].trim(),
            duration: mSc[4] || '',
            raw: prev.raw + '  ... ' + raw,
          };
          task.syscalls.push(entry);
          recordRelationship(task, entry);
        }
      }
      continue;
    }

    // ---- Normal syscall ----
    const mSc = reSyscall.exec(line);
    if (mSc) {
      const entry = {
        idx: task.syscalls.length + 1,
        timestamp: timestamp,
        name: mSc[1],
        args: mSc[2] || '',
        result: mSc[3].trim(),
        duration: mSc[4] || '',
        raw,
      };
      task.syscalls.push(entry);
      recordRelationship(task, entry);
      continue;
    }
  }

  // Helper: after parsing a syscall, detect clone/fork/vfork and record parent-child
  function recordRelationship(task, entry) {
    const name = entry.name;
    if ((name === 'clone' || name === 'clone3' || name === 'fork' || name === 'vfork') && entry.result) {
      const childPid = parseInt(entry.result, 10);
      if (childPid > 0) {
        parentOf.set(childPid, task.pid);
        // Detect CLONE_THREAD
        if (name === 'clone' || name === 'clone3') {
          if (/CLONE_THREAD/.test(entry.args)) {
            threadFlags.set(childPid, true);
          }
        }
      }
    }
    // execve -> update comm (always keep the latest successful exec)
    if (name === 'execve' && entry.result === '0') {
      const mExec = /^"([^"]+)"/.exec(entry.args);
      if (mExec) {
        task.execPath = mExec[1];
        task.comm = mExec[1].split('/').pop();
      }
    }
    // prctl(PR_SET_NAME, "name") -> thread/process name
    if (name === 'prctl' && /PR_SET_NAME/.test(entry.args) && (entry.result === '0' || entry.result.startsWith('0'))) {
      const mName = /PR_SET_NAME,\s*"([^"]+)"/.exec(entry.args);
      if (mName) {
        task.threadName = mName[1];
        // Also use as comm if not already set by execve
        if (!task.comm) task.comm = mName[1];
      }
    }
  }

  // Wire up parent-child + thread flag
  for (const [child, parent] of parentOf) {
    const t = ensureTask(child);
    t.ppid = parent;
    if (threadFlags.get(child)) {
      t.isThread = true;
    }
  }

  // Find root PIDs (no parent, or parent not in set)
  const rootPids = [];
  for (const [pid, info] of tasks) {
    if (info.ppid === null || !tasks.has(info.ppid)) {
      rootPids.push(pid);
    }
  }
  rootPids.sort((a, b) => a - b);

  return { tasks, rootPids };
}

// ---------------------------------------------------------------------------
// 2. UI RENDERING
// ---------------------------------------------------------------------------

const $ = (sel) => document.querySelector(sel);
const $$ = (sel) => document.querySelectorAll(sel);

let parsedData = null;   // { tasks, rootPids }
let selectedPid = null;

// ---- File input ----
$('#file-input').addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  $('#file-name').textContent = file.name;
  const reader = new FileReader();
  reader.onload = () => loadTrace(reader.result);
  reader.readAsText(file);
});

$('#btn-demo').addEventListener('click', () => {
  $('#file-name').textContent = 'demo.strace';
  loadTrace(generateDemo());
});

function loadTrace(text) {
  parsedData = parseStrace(text);
  selectedPid = null;
  renderStats();
  renderTree();
  renderDetail();
  populateSyscallFilter();
}

function renderStats() {
  if (!parsedData) return;
  const procs = [...parsedData.tasks.values()].filter(t => !t.isThread).length;
  const threads = [...parsedData.tasks.values()].filter(t => t.isThread).length;
  const calls = [...parsedData.tasks.values()].reduce((s, t) => s + t.syscalls.length, 0);
  $('#stats').textContent = `${procs} process(es)  ·  ${threads} thread(s)  ·  ${calls} syscalls`;
}

// ---- Tree ----

function renderTree() {
  const container = $('#tree-container');
  if (!parsedData) {
    container.innerHTML = `<div class="empty-state"><div class="icon">📂</div>Load an strace output file to begin</div>`;
    return;
  }

  container.innerHTML = '';
  const filter = $('#tree-search').value.toLowerCase();

  for (const pid of parsedData.rootPids) {
    const node = buildTreeNode(pid, 0, filter);
    if (node) container.appendChild(node);
  }
}

function buildTreeNode(pid, depth, filter) {
  const info = parsedData.tasks.get(pid);
  if (!info) return null;

  // Separate children into sub-processes and threads
  const childProcesses = [];
  const childThreads = [];
  for (const [cPid, cInfo] of parsedData.tasks) {
    if (cInfo.ppid === pid) {
      if (cInfo.isThread) childThreads.push(cPid);
      else childProcesses.push(cPid);
    }
  }
  childProcesses.sort((a, b) => a - b);
  childThreads.sort((a, b) => a - b);

  // Build child nodes first (so we know if any match filter)
  const threadNodes = childThreads.map(c => buildTreeNode(c, depth + 1, filter)).filter(Boolean);
  const processNodes = childProcesses.map(c => buildTreeNode(c, depth + 1, filter)).filter(Boolean);
  const allChildNodes = [...threadNodes, ...processNodes];

  // Filter logic
  const label = taskLabel(info);
  const matchesSelf = !filter || label.toLowerCase().includes(filter);
  if (!matchesSelf && allChildNodes.length === 0) return null;

  const div = document.createElement('div');
  div.className = 'tree-node';

  const row = document.createElement('div');
  row.className = 'tree-row' + (pid === selectedPid ? ' selected' : '');
  row.style.paddingLeft = (depth * 16 + 8) + 'px';

  const hasChildren = allChildNodes.length > 0;

  // Toggle
  const toggle = document.createElement('span');
  toggle.className = 'tree-toggle' + (hasChildren ? '' : ' leaf');
  toggle.textContent = hasChildren ? '▶' : '';
  row.appendChild(toggle);

  // Icon
  const icon = document.createElement('span');
  icon.className = 'tree-icon';
  icon.textContent = info.isThread ? '🧵' : '⚙️';
  row.appendChild(icon);

  // ID tag (PID / TID badge)
  const idTag = document.createElement('span');
  idTag.className = info.isThread ? 'tree-id-tag tid-tag' : 'tree-id-tag pid-tag';
  idTag.textContent = info.isThread ? `TID ${info.pid}` : `PID ${info.pid}`;
  row.appendChild(idTag);

  // Exec path / comm / thread name label
  if (!info.isThread && info.execPath) {
    const exec = document.createElement('span');
    exec.className = 'tree-exec';
    exec.textContent = info.execPath;
    exec.title = info.execPath;
    row.appendChild(exec);
  } else if (info.threadName) {
    const tname = document.createElement('span');
    tname.className = 'tree-thread-name';
    tname.textContent = info.threadName;
    tname.title = 'Thread name (from prctl PR_SET_NAME)';
    row.appendChild(tname);
  } else if (info.comm) {
    const comm = document.createElement('span');
    comm.className = 'tree-comm';
    comm.textContent = info.comm;
    row.appendChild(comm);
  }

  // Badge (syscall count)
  const badge = document.createElement('span');
  badge.className = 'tree-badge';
  badge.textContent = info.syscalls.length;
  row.appendChild(badge);

  div.appendChild(row);

  // Children container — threads first, then child processes, no group headers
  let childContainer = null;
  if (hasChildren) {
    childContainer = document.createElement('div');
    childContainer.className = 'tree-children';
    for (const tn of threadNodes) childContainer.appendChild(tn);
    for (const pn of processNodes) childContainer.appendChild(pn);
    div.appendChild(childContainer);
  }

  // Toggle expand
  const toggleExpand = () => {
    if (!childContainer) return;
    const open = childContainer.classList.toggle('open');
    toggle.textContent = open ? '▼' : '▶';
  };

  toggle.addEventListener('click', (e) => { e.stopPropagation(); toggleExpand(); });

  // Click to select
  row.addEventListener('click', () => {
    $$('.tree-row.selected').forEach(r => r.classList.remove('selected'));
    row.classList.add('selected');
    selectedPid = pid;
    renderDetail();
    populateSyscallFilter();
  });

  // Auto-expand if filter matches children or always expand root nodes
  if ((filter && hasChildren) || (depth === 0 && hasChildren)) {
    childContainer.classList.add('open');
    toggle.textContent = '▼';
  }

  return div;
}

function taskLabel(info) {
  let s = info.isThread ? `TID ${info.pid}` : `PID ${info.pid}`;
  if (info.threadName) s += ` (${info.threadName})`;
  else if (info.comm) s += ` (${info.comm})`;
  return s;
}

$('#tree-search').addEventListener('input', () => renderTree());

// ---- Expand All / Collapse All ----
$('#btn-expand-all').addEventListener('click', () => {
  $$('#tree-container .tree-children').forEach(el => el.classList.add('open'));
  $$('#tree-container .tree-toggle:not(.leaf)').forEach(el => el.textContent = '▼');
});

$('#btn-collapse-all').addEventListener('click', () => {
  $$('#tree-container .tree-children').forEach(el => el.classList.remove('open'));
  $$('#tree-container .tree-toggle:not(.leaf)').forEach(el => el.textContent = '▶');
});

// ---- Detail panel ----

let includeSubtasks = false;

$('#subtask-toggle').addEventListener('change', (e) => {
  includeSubtasks = e.target.checked;
  // Show/hide PID column
  $$('.col-pid').forEach(el => el.classList.toggle('hidden', !includeSubtasks));
  // Reset syscall name filter since the data scope changed
  selectedSyscallNames.clear();
  populateSyscallFilter();
  renderDetail();
});

// Collect all descendant PIDs (recursive)
function getDescendants(pid) {
  const result = [];
  for (const [cPid, cInfo] of parsedData.tasks) {
    if (cInfo.ppid === pid) {
      result.push(cPid);
      result.push(...getDescendants(cPid));
    }
  }
  return result;
}

// Gather syscalls for a task + optionally all descendants
function gatherSyscalls(pid) {
  const info = parsedData.tasks.get(pid);
  if (!info) return [];

  if (!includeSubtasks) {
    return info.syscalls.map(s => ({ ...s, _pid: pid }));
  }

  const allPids = [pid, ...getDescendants(pid)];
  const merged = [];
  for (const p of allPids) {
    const t = parsedData.tasks.get(p);
    if (t) {
      for (const s of t.syscalls) {
        merged.push({ ...s, _pid: p });
      }
    }
  }
  // Sort by timestamp string (works for HH:MM:SS.us and epoch formats)
  merged.sort((a, b) => {
    if (a.timestamp < b.timestamp) return -1;
    if (a.timestamp > b.timestamp) return 1;
    return 0;
  });
  return merged;
}

function renderDetail() {
  const body = $('#syscall-body');
  const title = $('#detail-title');
  const stats = $('#detail-stats');

  if (selectedPid === null || !parsedData) {
    title.textContent = 'Select a process or thread';
    stats.textContent = '';
    body.innerHTML = `<tr><td colspan="${includeSubtasks ? 7 : 6}"><div class="empty-state"><div class="icon">👈</div>Click a process or thread on the left</div></td></tr>`;
    return;
  }

  const info = parsedData.tasks.get(selectedPid);
  if (!info) return;

  title.textContent = taskLabel(info);

  const allSyscalls = gatherSyscalls(selectedPid);
  const filtered = applyFilters(allSyscalls);

  const totalCount = allSyscalls.length;
  let statsText = `${filtered.length} / ${totalCount} syscalls`;
  if (includeSubtasks) {
    const descCount = getDescendants(selectedPid).length;
    statsText += `  ·  (+${descCount} sub-tasks)`;
  }
  statsText += (info.ppid !== null ? `  ·  parent: PID ${info.ppid}` : '');
  statsText += (info.isThread ? '  ·  thread' : '  ·  process');
  stats.textContent = statsText;

  // Virtual rendering: for huge lists just render rows (DOM is fast enough for ~50k)
  const fragment = document.createDocumentFragment();

  for (const sc of filtered) {
    const tr = document.createElement('tr');

    const tdIdx = document.createElement('td');
    tdIdx.textContent = sc.idx;
    tr.appendChild(tdIdx);

    // PID/TID column (visible only when sub-tasks included)
    if (includeSubtasks) {
      const tdPid = document.createElement('td');
      tdPid.className = 'col-pid';
      const taskInfo = parsedData.tasks.get(sc._pid);
      const pidLabel = taskInfo && taskInfo.isThread ? `TID ${sc._pid}` : `PID ${sc._pid}`;
      tdPid.textContent = pidLabel;
      if (sc._pid !== selectedPid) {
        tdPid.classList.add('subtask-pid');
      }
      tr.appendChild(tdPid);
    }

    const tdTs = document.createElement('td');
    tdTs.textContent = sc.timestamp;
    tr.appendChild(tdTs);

    const tdName = document.createElement('td');
    tdName.textContent = sc.name;
    tdName.className = syscallColorClass(sc.name);
    tr.appendChild(tdName);

    const tdArgs = document.createElement('td');
    tdArgs.className = 'args-cell';
    const argsText = document.createElement('span');
    argsText.className = 'args-text';
    argsText.textContent = sc.args;
    tdArgs.appendChild(argsText);
    tdArgs.title = sc.args;
    // Add expand button for long args (threshold: 80 chars)
    if (sc.args.length > 80) {
      const expandBtn = document.createElement('button');
      expandBtn.className = 'args-expand-btn';
      expandBtn.textContent = '⋯';
      expandBtn.title = 'Expand arguments';
      expandBtn.addEventListener('click', (e) => {
        e.stopPropagation();
        const isExpanded = tdArgs.classList.toggle('expanded');
        expandBtn.textContent = isExpanded ? '⊟' : '⋯';
        expandBtn.title = isExpanded ? 'Collapse arguments' : 'Expand arguments';
      });
      tdArgs.appendChild(expandBtn);
    }
    tr.appendChild(tdArgs);

    const tdRes = document.createElement('td');
    tdRes.textContent = sc.result;
    tdRes.className = resultClass(sc.result);
    tr.appendChild(tdRes);

    const tdDur = document.createElement('td');
    tdDur.textContent = sc.duration ? sc.duration + 's' : '';
    tr.appendChild(tdDur);

    fragment.appendChild(tr);
  }

  body.innerHTML = '';
  body.appendChild(fragment);

  // Update colspan for empty state
  const colCount = includeSubtasks ? 7 : 6;
  body.querySelectorAll('td[colspan]').forEach(td => td.setAttribute('colspan', colCount));
}

function resultClass(result) {
  if (!result) return '';
  if (result.startsWith('-')) return 'res-err';
  if (result === '0' || result === '0x0' || parseInt(result, 10) >= 0) return 'res-ok';
  return '';
}

function syscallColorClass(name) {
  if (/^(read|pread|readv|recvmsg|recvfrom|readlink|getdents)/.test(name)) return 'sc-read';
  if (/^(write|pwrite|writev|sendmsg|sendto|sendfile)/.test(name)) return 'sc-write';
  if (/^(open|openat)/.test(name)) return 'sc-open';
  if (/^(close)/.test(name)) return 'sc-close';
  if (/^(execve)/.test(name)) return 'sc-exec';
  if (/^(clone|fork|vfork)/.test(name)) return 'sc-fork';
  if (/^(rt_sig|kill|tgkill|tkill)/.test(name)) return 'sc-signal';
  if (/^(socket|bind|listen|accept|connect|getsockopt|setsockopt|shutdown)/.test(name)) return 'sc-net';
  if (/^(mmap|mprotect|munmap|brk|mremap)/.test(name)) return 'sc-mem';
  return '';
}

// ---- Filters state ----
let activeResultFilter = 'all';   // 'all' | 'ok' | 'err'
let activeTypeFilter = 'all';     // 'all' | 'syscalls' | 'signals' | 'exits'
let selectedSyscallNames = new Set(); // empty = all

// Classify a syscall entry
function classifyEntry(sc) {
  if (/^\+\+\+/.test(sc.name)) return 'exit';
  if (/^(SIG[A-Z]+|---)/.test(sc.name) || /^---/.test(sc.raw)) return 'signal';
  return 'syscall';
}

function entryResultType(sc) {
  if (!sc.result || sc.result === '---' || sc.result === '') return 'none';
  if (sc.result.startsWith('-')) return 'err';
  return 'ok';
}

function applyFilters(syscalls) {
  let filtered = syscalls;

  // Result filter
  if (activeResultFilter === 'ok') {
    filtered = filtered.filter(s => entryResultType(s) === 'ok');
  } else if (activeResultFilter === 'err') {
    filtered = filtered.filter(s => entryResultType(s) === 'err');
  }

  // Type filter
  if (activeTypeFilter === 'syscalls') {
    filtered = filtered.filter(s => classifyEntry(s) === 'syscall');
  } else if (activeTypeFilter === 'signals') {
    filtered = filtered.filter(s => classifyEntry(s) === 'signal');
  } else if (activeTypeFilter === 'exits') {
    filtered = filtered.filter(s => classifyEntry(s) === 'exit');
  }

  // Syscall name filter
  if (selectedSyscallNames.size > 0) {
    filtered = filtered.filter(s => selectedSyscallNames.has(s.name));
  }

  // Text search
  const filterText = $('#syscall-search').value.toLowerCase();
  if (filterText) {
    filtered = filtered.filter(s =>
      s.name.toLowerCase().includes(filterText) ||
      s.args.toLowerCase().includes(filterText) ||
      s.result.toLowerCase().includes(filterText) ||
      s.raw.toLowerCase().includes(filterText)
    );
  }

  return filtered;
}

// ---- Result filter pills ----
$('#result-filter').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill');
  if (!pill) return;
  $('#result-filter').querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
  pill.classList.add('active');
  activeResultFilter = pill.dataset.value;
  renderDetail();
});

// ---- Type filter pills ----
$('#type-filter').addEventListener('click', (e) => {
  const pill = e.target.closest('.pill');
  if (!pill) return;
  $('#type-filter').querySelectorAll('.pill').forEach(p => p.classList.remove('active'));
  pill.classList.add('active');
  activeTypeFilter = pill.dataset.value;
  renderDetail();
});

// ---- Syscall name multi-select dropdown ----
function populateSyscallFilter() {
  const list = $('#sn-list');
  list.innerHTML = '';
  if (selectedPid === null || !parsedData) { updateNameButton(); return; }
  const info = parsedData.tasks.get(selectedPid);
  if (!info) { updateNameButton(); return; }

  // Count each syscall name (including sub-tasks if toggled)
  const allSyscalls = gatherSyscalls(selectedPid);
  const counts = new Map();
  for (const s of allSyscalls) {
    if (classifyEntry(s) === 'syscall') {
      counts.set(s.name, (counts.get(s.name) || 0) + 1);
    }
  }
  const sorted = [...counts.keys()].sort();

  // Prune stale selections
  for (const s of selectedSyscallNames) {
    if (!counts.has(s)) selectedSyscallNames.delete(s);
  }

  for (const n of sorted) {
    const label = document.createElement('label');
    label.className = 'sn-option';
    label.dataset.name = n.toLowerCase();
    const cb = document.createElement('input');
    cb.type = 'checkbox';
    cb.value = n;
    cb.checked = selectedSyscallNames.size === 0 || selectedSyscallNames.has(n);
    cb.addEventListener('change', () => {
      if (cb.checked) {
        selectedSyscallNames.add(n);
      } else {
        // If set is empty (meaning "all"), populate it first so we can subtract
        if (selectedSyscallNames.size === 0) {
          for (const s of sorted) selectedSyscallNames.add(s);
        }
        selectedSyscallNames.delete(n);
      }
      if (selectedSyscallNames.size === sorted.length) selectedSyscallNames.clear();
      updateNameButton();
      renderDetail();
    });
    const nameSpan = document.createElement('span');
    nameSpan.className = 'sn-name ' + syscallColorClass(n);
    nameSpan.textContent = n;
    const countSpan = document.createElement('span');
    countSpan.className = 'sn-count';
    countSpan.textContent = counts.get(n);
    label.appendChild(cb);
    label.appendChild(nameSpan);
    label.appendChild(countSpan);
    list.appendChild(label);
  }
  updateNameButton();
}

function updateNameButton() {
  const btn = $('#syscall-name-btn');
  if (selectedSyscallNames.size === 0) {
    btn.textContent = 'All names ▾';
    btn.classList.remove('pill-active-filter');
  } else if (selectedSyscallNames.size === 1) {
    btn.textContent = [...selectedSyscallNames][0] + ' ▾';
    btn.classList.add('pill-active-filter');
  } else {
    btn.textContent = selectedSyscallNames.size + ' names ▾';
    btn.classList.add('pill-active-filter');
  }
}

function positionDropdown() {
  const btn = $('#syscall-name-btn');
  const dd = $('#syscall-name-dropdown');
  const rect = btn.getBoundingClientRect();
  const ddHeight = 380;
  const spaceBelow = window.innerHeight - rect.bottom - 8;
  const spaceAbove = rect.top - 8;

  if (spaceBelow >= ddHeight || spaceBelow >= spaceAbove) {
    // Open downward
    dd.style.top = rect.bottom + 4 + 'px';
    dd.style.left = rect.left + 'px';
    dd.style.bottom = 'auto';
    dd.style.maxHeight = Math.min(ddHeight, spaceBelow) + 'px';
  } else {
    // Open upward
    dd.style.bottom = (window.innerHeight - rect.top + 4) + 'px';
    dd.style.left = rect.left + 'px';
    dd.style.top = 'auto';
    dd.style.maxHeight = Math.min(ddHeight, spaceAbove) + 'px';
  }
}

$('#syscall-name-btn').addEventListener('click', (e) => {
  e.stopPropagation();
  const dd = $('#syscall-name-dropdown');
  dd.classList.toggle('hidden');
  if (!dd.classList.contains('hidden')) {
    positionDropdown();
  }
});

document.addEventListener('click', (e) => {
  const dd = $('#syscall-name-dropdown');
  if (!dd.classList.contains('hidden') && !e.target.closest('#syscall-name-filter')) {
    dd.classList.add('hidden');
  }
});

$('#syscall-name-search').addEventListener('input', (e) => {
  const q = e.target.value.toLowerCase();
  $$('#sn-list .sn-option').forEach(opt => {
    opt.style.display = opt.dataset.name.includes(q) ? '' : 'none';
  });
});

$('#sn-select-all').addEventListener('click', () => {
  selectedSyscallNames.clear();
  $$('#sn-list input[type=checkbox]').forEach(cb => cb.checked = true);
  updateNameButton();
  renderDetail();
});

$('#sn-clear-all').addEventListener('click', () => {
  $$('#sn-list input[type=checkbox]').forEach(cb => {
    cb.checked = false;
    selectedSyscallNames.add(cb.value);
  });
  // Set to contain all names to mean "none selected" — but we need the inverse logic.
  // Actually: clear the set and add a sentinel
  selectedSyscallNames.clear();
  selectedSyscallNames.add('__NONE__');
  updateNameButton();
  renderDetail();
});

$('#syscall-search').addEventListener('input', () => renderDetail());

// ---- Resizer ----

(function initResizer() {
  const resizer = $('#resizer');
  const panel = $('#tree-panel');
  let startX, startW;

  resizer.addEventListener('mousedown', (e) => {
    e.preventDefault();
    startX = e.clientX;
    startW = panel.offsetWidth;
    resizer.classList.add('active');
    document.addEventListener('mousemove', onMove);
    document.addEventListener('mouseup', onUp);
  });

  function onMove(e) {
    const dx = e.clientX - startX;
    const newW = Math.max(200, Math.min(window.innerWidth * 0.5, startW + dx));
    panel.style.width = newW + 'px';
  }

  function onUp() {
    resizer.classList.remove('active');
    document.removeEventListener('mousemove', onMove);
    document.removeEventListener('mouseup', onUp);
  }
})();

// ---- Column Resizer ----
(function initColumnResizers() {
  const table = $('#syscall-table');
  const headers = table.querySelectorAll('thead th');

  headers.forEach((th) => {
    const handle = document.createElement('div');
    handle.className = 'col-resizer';
    th.appendChild(handle);

    let startX, startW;

    handle.addEventListener('mousedown', (e) => {
      e.preventDefault();
      e.stopPropagation();
      startX = e.clientX;
      startW = th.offsetWidth;
      handle.classList.add('active');
      document.body.style.cursor = 'col-resize';

      const onMove = (ev) => {
        const dx = ev.clientX - startX;
        const newW = Math.max(30, startW + dx);
        th.style.width = newW + 'px';
        th.style.minWidth = newW + 'px';
        th.style.maxWidth = newW + 'px';
      };

      const onUp = () => {
        handle.classList.remove('active');
        document.body.style.cursor = '';
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      };

      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    });
  });
})();

// ---------------------------------------------------------------------------
// 3. DEMO DATA GENERATOR
// ---------------------------------------------------------------------------

function generateDemo() {
  // Build a realistic multi-process strace output
  const lines = [];
  const ts = (base, offset) => {
    const t = base + offset;
    const s = Math.floor(t);
    const us = Math.floor((t - s) * 1000000);
    const h = Math.floor(s / 3600) % 24;
    const m = Math.floor(s / 60) % 60;
    const sec = s % 60;
    return `${String(h).padStart(2,'0')}:${String(m).padStart(2,'0')}:${String(sec).padStart(2,'0')}.${String(us).padStart(6,'0')}`;
  };

  const base = 36000; // 10:00:00
  let t = 0;
  const dt = () => { t += 0.00002 + Math.random() * 0.0005; return t; };
  const dur = () => (Math.random() * 0.001).toFixed(6);

  const pid1 = 1000;
  const pid2 = 1001;
  const pid3 = 1002;
  const tid1 = 1003;
  const tid2 = 1004;
  const tid3 = 1005;
  const pid4 = 1006;

  // PID 1000: parent process (bash-like)
  lines.push(`${pid1}  ${ts(base,dt())} execve("/bin/bash", ["bash", "-c", "app"], [/* 32 vars */]) = 0 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} brk(NULL)                = 0x55a000 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} openat(AT_FDCWD, "/etc/ld.so.cache", O_RDONLY|O_CLOEXEC) = 3 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} read(3, "\\177ELF...", 832) = 832 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} close(3)                 = 0 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} mmap(NULL, 8192, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) = 0x7f3000 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} openat(AT_FDCWD, "/lib/x86_64-linux-gnu/libc.so.6", O_RDONLY|O_CLOEXEC) = 3 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} read(3, "\\177ELF...", 832) = 832 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} mmap(NULL, 2036952, PROT_READ, MAP_PRIVATE|MAP_DENYWRITE, 3, 0) = 0x7f1000 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} mprotect(0x7f1000, 1847296, PROT_NONE) = 0 <${dur()}>`);
  lines.push(`${pid1}  ${ts(base,dt())} close(3)                 = 0 <${dur()}>`);

  // PID 1000 forks PID 1001
  lines.push(`${pid1}  ${ts(base,dt())} clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f3000) = ${pid2} <${dur()}>`);

  // PID 1001: child process (app server)
  lines.push(`${pid2}  ${ts(base,dt())} execve("/usr/bin/app-server", ["app-server", "--port", "8080"], [/* 32 vars */]) = 0 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} brk(NULL)                = 0x55b000 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} openat(AT_FDCWD, "/etc/app.conf", O_RDONLY) = 3 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} read(3, "port=8080\\nworkers=4\\n", 4096) = 28 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} close(3)                 = 0 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} socket(AF_INET, SOCK_STREAM|SOCK_CLOEXEC, IPPROTO_TCP) = 4 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} setsockopt(4, SOL_SOCKET, SO_REUSEADDR, [1], 4) = 0 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} bind(4, {sa_family=AF_INET, sin_port=htons(8080), sin_addr=inet_addr("0.0.0.0")}, 16) = 0 <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} listen(4, 128)           = 0 <${dur()}>`);

  // PID 1001 creates threads TID 1003, TID 1004
  lines.push(`${pid2}  ${ts(base,dt())} clone(child_stack=0x7f4000, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tidptr=0x7f4700, tls=0x7f4700, child_tidptr=0x7f4a00) = ${tid1} <${dur()}>`);
  lines.push(`${pid2}  ${ts(base,dt())} clone(child_stack=0x7f5000, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tidptr=0x7f5700, tls=0x7f5700, child_tidptr=0x7f5a00) = ${tid2} <${dur()}>`);

  // Threads set their names via prctl
  lines.push(`${tid1}  ${ts(base,dt())} prctl(PR_SET_NAME, "http-worker-1") = 0 <${dur()}>`);
  lines.push(`${tid2}  ${ts(base,dt())} prctl(PR_SET_NAME, "db-writer")   = 0 <${dur()}>`);

  // PID 1001 forks PID 1002 (worker process)
  lines.push(`${pid2}  ${ts(base,dt())} clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f6000) = ${pid3} <${dur()}>`);

  // PID 1001 also forks PID 1006 (logger)
  lines.push(`${pid2}  ${ts(base,dt())} clone(child_stack=NULL, flags=CLONE_CHILD_CLEARTID|CLONE_CHILD_SETTID|SIGCHLD, child_tidptr=0x7f7000) = ${pid4} <${dur()}>`);

  // TID 1003 (worker thread 1)
  for (let i = 0; i < 12; i++) {
    const fd = 5 + Math.floor(Math.random() * 3);
    lines.push(`${tid1}  ${ts(base,dt())} accept4(4, {sa_family=AF_INET, sin_port=htons(${40000+i}), sin_addr=inet_addr("192.168.1.${10+i}")}, [16], SOCK_CLOEXEC) = ${fd} <${dur()}>`);
    lines.push(`${tid1}  ${ts(base,dt())} read(${fd}, "GET /api/data HTTP/1.1\\r\\n...", 8192) = 245 <${dur()}>`);
    lines.push(`${tid1}  ${ts(base,dt())} write(${fd}, "HTTP/1.1 200 OK\\r\\n...", 1024) = 1024 <${dur()}>`);
    lines.push(`${tid1}  ${ts(base,dt())} close(${fd})             = 0 <${dur()}>`);
  }

  // TID 1004 (worker thread 2)
  for (let i = 0; i < 8; i++) {
    const fd = 8 + Math.floor(Math.random() * 3);
    lines.push(`${tid2}  ${ts(base,dt())} accept4(4, {sa_family=AF_INET, sin_port=htons(${41000+i}), sin_addr=inet_addr("10.0.0.${i+1}")}, [16], SOCK_CLOEXEC) = ${fd} <${dur()}>`);
    lines.push(`${tid2}  ${ts(base,dt())} read(${fd}, "POST /api/submit HTTP/1.1\\r\\n...", 8192) = 512 <${dur()}>`);
    lines.push(`${tid2}  ${ts(base,dt())} openat(AT_FDCWD, "/var/lib/app/data.db", O_RDWR) = 11 <${dur()}>`);
    lines.push(`${tid2}  ${ts(base,dt())} write(11, "INSERT ...", 128) = 128 <${dur()}>`);
    lines.push(`${tid2}  ${ts(base,dt())} close(11)                = 0 <${dur()}>`);
    lines.push(`${tid2}  ${ts(base,dt())} write(${fd}, "HTTP/1.1 201 Created\\r\\n...", 256) = 256 <${dur()}>`);
    lines.push(`${tid2}  ${ts(base,dt())} close(${fd})             = 0 <${dur()}>`);
  }

  // PID 1002 (worker process)
  lines.push(`${pid3}  ${ts(base,dt())} execve("/usr/bin/worker", ["worker", "--id", "1"], [/* 32 vars */]) = 0 <${dur()}>`);
  lines.push(`${pid3}  ${ts(base,dt())} brk(NULL)                = 0x55c000 <${dur()}>`);
  for (let i = 0; i < 10; i++) {
    lines.push(`${pid3}  ${ts(base,dt())} openat(AT_FDCWD, "/var/spool/jobs/job_${1000+i}.dat", O_RDONLY) = 3 <${dur()}>`);
    lines.push(`${pid3}  ${ts(base,dt())} read(3, "job data ${i}...", 4096) = ${100+i*10} <${dur()}>`);
    lines.push(`${pid3}  ${ts(base,dt())} close(3)                 = 0 <${dur()}>`);
    lines.push(`${pid3}  ${ts(base,dt())} write(1, "Processed job ${1000+i}\\n", ${20+i}) = ${20+i} <${dur()}>`);
  }

  // PID 1002 creates a thread TID 1005
  lines.push(`${pid3}  ${ts(base,dt())} clone(child_stack=0x7fa000, flags=CLONE_VM|CLONE_FS|CLONE_FILES|CLONE_SIGHAND|CLONE_THREAD|CLONE_SYSVSEM|CLONE_SETTLS|CLONE_PARENT_SETTID|CLONE_CHILD_CLEARTID, parent_tidptr=0x7fa700, tls=0x7fa700, child_tidptr=0x7faa00) = ${tid3} <${dur()}>`);

  // Thread sets its name
  lines.push(`${tid3}  ${ts(base,dt())} prctl(PR_SET_NAME, "heartbeat")   = 0 <${dur()}>`);

  // TID 1005 (worker helper thread)
  for (let i = 0; i < 6; i++) {
    lines.push(`${tid3}  ${ts(base,dt())} futex(0x7fa700, FUTEX_WAIT_PRIVATE, 0, {tv_sec=1, tv_nsec=0}) = 0 <0.100000>`);
    lines.push(`${tid3}  ${ts(base,dt())} write(2, "heartbeat ${i}\\n", 14) = 14 <${dur()}>`);
  }

  // PID 1006 (logger process)
  lines.push(`${pid4}  ${ts(base,dt())} execve("/usr/bin/logger", ["logger", "--file", "/var/log/app.log"], [/* 32 vars */]) = 0 <${dur()}>`);
  lines.push(`${pid4}  ${ts(base,dt())} openat(AT_FDCWD, "/var/log/app.log", O_WRONLY|O_CREAT|O_APPEND, 0644) = 3 <${dur()}>`);
  for (let i = 0; i < 15; i++) {
    lines.push(`${pid4}  ${ts(base,dt())} read(0, "log message ${i}\\n", 4096) = ${15+i} <${dur()}>`);
    lines.push(`${pid4}  ${ts(base,dt())} write(3, "2026-03-04 10:00:00 log message ${i}\\n", ${40+i}) = ${40+i} <${dur()}>`);
  }
  lines.push(`${pid4}  ${ts(base,dt())} close(3)                 = 0 <${dur()}>`);

  // PID 1000 waits
  lines.push(`${pid1}  ${ts(base,dt())} wait4(-1, [{WIFEXITED(s) && WEXITSTATUS(s) == 0}], 0, NULL) = ${pid2} <${dur()}>`);

  // Some signals
  lines.push(`${pid2}  ${ts(base,dt())} --- SIGCHLD {si_signo=SIGCHLD, si_code=CLD_EXITED, si_pid=${pid3}, si_uid=1000, si_status=0} ---`);
  lines.push(`${pid2}  ${ts(base,dt())} rt_sigreturn({mask=[]})   = 0 <${dur()}>`);

  // Exits
  lines.push(`${tid3}  ${ts(base,dt())} +++ exited with 0 +++`);
  lines.push(`${pid3}  ${ts(base,dt())} +++ exited with 0 +++`);
  lines.push(`${pid4}  ${ts(base,dt())} +++ exited with 0 +++`);
  lines.push(`${tid1}  ${ts(base,dt())} +++ exited with 0 +++`);
  lines.push(`${tid2}  ${ts(base,dt())} +++ exited with 0 +++`);
  lines.push(`${pid2}  ${ts(base,dt())} +++ exited with 0 +++`);
  lines.push(`${pid1}  ${ts(base,dt())} +++ exited with 0 +++`);

  return lines.join('\n');
}
