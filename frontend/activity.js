"use strict";
{
  const panel = el("activity"), list = el("log-lines"), note = el("log-note"), badge = el("log-badge");
  // Rule blocks are expected outcomes, so only failures raise the badge.
  const alertKinds = new Set(["错误", "上游"]);
  let cursor = 0, revision = 0, timer, clearing = false, unseen = 0;
  function paintBadge() {
    badge.hidden = panel.open || !unseen;
    setText(badge, unseen + " 条错误");
  }
  function append(entry) {
    const row = document.createElement("div");
    row.className = "log-line";
    row.dataset.kind = entry.Kind;
    const key = vmKey(entry.VM), vm = machines.get(key)?.vm;
    const source = vm?.Name || entry.VM.split(/[\\/]/).pop() || "GuestGate";
    const timestamp = new Date(entry.Time).toLocaleTimeString(document.documentElement.lang, {hour12:false});
    for (const text of [timestamp, source]) {
      const cell = document.createElement("span");
      cell.textContent = text;
      row.append(cell);
    }
    for (const text of [entry.Kind, entry.Kind === "录制" ? displayPath(entry.Message) : entry.Message]) {
      const cell = document.createElement("span");
      setText(cell, text);
      row.append(cell);
    }
    row.children[1].title = displayPath(entry.VM || source);
    return row;
  }
  async function read(ticket) {
    try {
      // Leave selected rows in place even when the history reaches its limit.
      if (hasSelectedText(list)) return;
      const batch = await api.ActivitySince(cursor);
      if (ticket !== revision || hasSelectedText(list)) return;
      if (!panel.open) {
        // Collapsed: rows still append so opening shows them, and alerts raise the badge.
        unseen += batch.filter(entry => alertKinds.has(entry.Kind)).length;
        paintBadge();
      }
      if (batch.length) {
        const follow = !list.childElementCount || list.scrollHeight-list.scrollTop-list.clientHeight < 24;
        const rows = document.createDocumentFragment();
        for (const entry of batch) rows.append(append(entry));
        list.append(rows);
        cursor = batch[batch.length-1].ID;
        while (list.childElementCount > 1000) list.firstElementChild.remove();
        if (follow) list.scrollTop = list.scrollHeight;
      }
      setLiveText(note, list.childElementCount ? "最近 "+list.childElementCount+" 条" : "暂无活动记录");
    } catch (e) {
      if (ticket === revision) setText(note, "读取日志失败 · "+String(e));
    } finally {
      if (ticket === revision) timer = setTimeout(()=>read(ticket), panel.open ? 900 : 2000);
    }
  }
  function refreshLog() {
    clearTimeout(timer);
    const ticket = ++revision;
    if (panel.open) unseen = 0;
    paintBadge();
    if (!clearing) read(ticket);
  }
  panel.ontoggle = refreshLog;
  refreshLog();
  panel.onkeydown = event => {
    if (event.key === "Escape") { panel.open = false; panel.querySelector("summary").focus(); }
  };
  el("log-copy").onclick = async () => {
    const lines = Array.from(list.children,row => Array.from(row.children,cell=>cell.textContent).join("\t"));
    if (!lines.length) return;
    try { await window.runtime.ClipboardSetText(lines.join("\r\n")); }
    catch(e) { setText(note, "复制失败 · "+String(e)); }
  };
  el("log-clear").onclick = async () => {
    if (clearing) return;
    clearing = true;
    refreshLog();
    try {
      cursor = await api.ClearActivity();
      list.replaceChildren();
    } catch(e) { setText(note, "清空失败 · "+String(e)); }
    finally { clearing = false; refreshLog(); }
  };
}
