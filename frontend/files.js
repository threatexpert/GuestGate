"use strict";

const fileManagers = new Map();
let fileDialogSequence = 0;

function initFileManager() {
  // Only the visible dialog may accept a native drop. Transfers keep receiving
  // progress for their own VM even when the dialog is hidden.
  window.runtime.OnFileDrop(() => {}, true);
  window.runtime.EventsOn("guestgate:file-drop", event => {
    for (const manager of fileManagers.values()) {
      if (manager.dialog.open) { manager.drop(event); break; }
    }
  });
  window.runtime.EventsOn("guestgate:file-progress", event => {
    if (event?.vm) fileManagers.get(vmKey(event.vm))?.progress(event);
  });
}

function syncFileManager() {
  for (const [key, manager] of fileManagers) {
    const state = states[key];
    if (!state?.Running || state.Phase !== "ready" || !state.IsolatedNetwork || state.SessionID !== manager.session) {
      manager.close();
    }
  }
}

function openFileManager(key) {
  const state = states[key], vm = machines.get(key)?.vm;
  if (!vm || state?.Phase !== "ready" || !state.IsolatedNetwork) return;
  const existing = fileManagers.get(key);
  if (existing?.session === state.SessionID) { existing.show(); return; }
  existing?.close();
  const manager = createFileManager(key, vm, state.SessionID);
  fileManagers.set(key, manager);
  manager.start();
}

function createFileDialogElements() {
  const fragment = el("file-dialogs").content.cloneNode(true);
  const suffix = "-" + ++fileDialogSequence;
  const elements = new Map();
  for (const element of fragment.querySelectorAll("[id]")) {
    elements.set(element.id, element);
    element.dataset.fileId = element.id;
    element.id += suffix;
  }
  for (const label of fragment.querySelectorAll("label[for]")) label.htmlFor += suffix;
  for (const dialog of fragment.querySelectorAll("dialog")) {
    dialog.setAttribute("aria-labelledby", dialog.getAttribute("aria-labelledby") + suffix);
    i18n.register(dialog);
  }
  document.body.append(fragment);
  return name => elements.get("files-" + name);
}

function fileClientCommand(address, kind, windows) {
  const curl = windows ? "curl.exe" : "curl";
  const interpreter = kind === "python" ? "python3" : "iex";
  return `${curl} http://${address} | ${interpreter}`;
}

function createFileManager(key, vm, session) {
  const node = createFileDialogElements();
  const dialog = node("dialog"), confirmDelete = node("delete-dialog");
  const opener = cards.get(key).querySelector(".open-files");
  opener.setAttribute("aria-controls", dialog.id);
  const t = {vm:vm.Path, family:vm.GuestOSFamily, session, id:"",
    path:"", listTicket:0, pages:[], index:0, pollFailures:0, connected:false, transfer:null};
  const commandDrafts = new Map();
  let finished = false;

  function indicate(state) {
    if (state) opener.dataset.fileState = state;
    else delete opener.dataset.fileState;
    const label = {waiting:"文件管理（等待连接）", connected:"文件管理（已连接）"}[state] || "文件管理…";
    i18n.setAttribute(opener, "aria-label", label);
    i18n.setAttribute(opener, "title", label);
  }
  function message(text = "", error = false) {
    node("status").dataset.error = String(error);
    setText(node("status"), text);
  }
  function report(err) {
    if (!finished) message(String(err).replace(/^Error: /, ""), true);
  }
  const args = () => [t.vm, t.session, t.id];
  const button = (label, action) => {
    const b = document.createElement("button");
    b.type = "button";
    setText(b, label);
    b.onclick = action;
    return b;
  };
  function show() {
    if (!dialog.open) dialog.showModal();
    opener.setAttribute("aria-expanded", "true");
  }
  function hide() {
    if (dialog.open) dialog.close();
    opener.setAttribute("aria-expanded", "false");
  }
  function close() {
    if (!dialog.isConnected) return;
    finished = true;
    fileManagers.delete(key);
    clearTimeout(t.timer);
    if (confirmDelete.open) confirmDelete.close("cancel");
    hide();
    dialog.remove();
    confirmDelete.remove();
    indicate("");
    opener.removeAttribute("aria-controls");
    if (t.id) api.FileClose(...args()).catch(() => {});
  }
  function end(text, error = false) {
    finished = true;
    t.connected = false;
    if (!dialog.open) { close(); return; }
    indicate("");
    if (confirmDelete.open) confirmDelete.close("cancel");
    node("browser").hidden = node("setup").hidden = node("hide").hidden = true;
    message(text, error);
  }
  node("close").onclick = close;
  node("hide").onclick = hide;
  dialog.oncancel = event => { event.preventDefault(); close(); };

  function showScript() {
    const kind = node("client").value;
    const windows = t.family === "windows";
    const address = kind === "python" ? t.pythonDownloadAddress : t.downloadAddress;
    node("download").hidden = !address;
    node("downloaded").hidden = !!address;
    node("client").disabled = !t.downloadAddress && !t.pythonDownloadAddress;
    node("url").textContent = address ? "http://" + address : "";
    setText(node("command-label"), windows || kind === "powershell" ? "在虚拟机的 PowerShell 中执行" : "在虚拟机的终端中执行");
    node("command").value = address ? commandDrafts.get(address) ?? fileClientCommand(address, kind, windows) : "";
    node("copy-command").disabled = !node("command").value;
  }
  function updateDownloads(state) {
    if (t.downloadAddress === state.downloadAddress && t.pythonDownloadAddress === state.pythonDownloadAddress) return;
    t.downloadAddress = state.downloadAddress;
    t.pythonDownloadAddress = state.pythonDownloadAddress;
    showScript();
  }
  node("client").onchange = showScript;
  node("command").oninput = () => {
    const address = node("client").value === "python" ? t.pythonDownloadAddress : t.downloadAddress;
    commandDrafts.set(address, node("command").value);
    node("copy-command").disabled = !node("command").value;
  };
  async function copy(text) {
    try {
      await window.runtime.ClipboardSetText(text);
      if (!finished) message("已复制。");
    } catch (err) { report(err); }
  }
  node("copy-url").onclick = () => copy(node("url").textContent);
  node("copy-command").onclick = () => copy(node("command").value);

  function connected() {
    if (t.connected) return;
    t.connected = true;
    indicate("connected");
    node("setup").hidden = true;
    node("browser").hidden = false;
    message();
    listPage("");
  }
  async function poll() {
    if (finished) return;
    try {
      const state = await api.FileState(...args());
      if (finished) return;
      t.pollFailures = 0;
      if (state.connected) connected();
      else if (t.connected || !state.address) {
        end("文件连接已结束。请重新打开文件管理并使用新脚本。");
        return;
      } else updateDownloads(state);
    } catch (err) {
      if (finished) return;
      if (++t.pollFailures >= 3 || String(err).includes("文件管理会话已结束")) {
        end(String(err).replace(/^Error: /, ""), true);
        return;
      }
      report(err);
    }
    if (!finished) t.timer = setTimeout(poll, t.connected ? 1900 : 750);
  }
  async function start() {
    setRawText(node("machine"), vm.Name);
    node("client").value = t.family === "windows" ? "powershell" : "python";
    message("正在准备文件连接…");
    show();
    try {
      const info = await api.FileOpen(t.vm, t.session);
      t.id = info.id;
      if (finished) { await api.FileClose(...args()); return; }
      updateDownloads(info);
      node("setup").hidden = false;
      indicate("waiting");
      message();
      poll();
    } catch (err) {
      if (!finished) end(String(err).replace(/^Error: /, ""), true);
    }
  }

  function crumbs() {
    const nav = node("crumbs");
    nav.replaceChildren();
    const root = button("共享文件夹", () => listPage(""));
    nav.append(root);
    let parent = "", last = root;
    for (const name of t.path.split("/").filter(Boolean)) {
      parent = parent ? parent + "/" + name : name;
      const path = parent;
      last = document.createElement("button");
      last.type = "button";
      last.textContent = name;
      last.dir = "auto";
      last.onclick = () => listPage(path);
      nav.append(" / ", last);
    }
    last.setAttribute("aria-current", "location");
  }
  function renderPage() {
    const page = t.pages[t.index], body = node("rows");
    const fragment = document.createDocumentFragment();
    const kinds = {dir:"文件夹", file:"文件", link:"链接", other:"其他"};
    for (const entry of page.entries) {
      const tr = document.createElement("tr");
      const name = document.createElement("bdi");
      name.textContent = entry.name;
      const path = t.path ? t.path + "/" + entry.name : entry.name;
      const cell = tr.insertCell();
      if (entry.kind === "dir") {
        const open = document.createElement("button");
        open.type = "button";
        open.className = "files-entry-name";
        open.append(name);
        open.onclick = () => listPage(path);
        cell.append(open);
      } else cell.append(name);
      setText(tr.insertCell(), kinds[entry.kind] || "其他");
      tr.insertCell().textContent = entry.kind === "file" ? formatBytes(entry.size) : "—";
      tr.insertCell().textContent = entry.modified ? new Date(entry.modified * 1000).toLocaleString(document.documentElement.lang) : "—";
      const actions = tr.insertCell();
      actions.className = "files-row-actions";
      if (entry.kind === "file" && Number.isSafeInteger(entry.size) && entry.size >= 0) {
        const save = button("另存为…", () => transfer("download", path, entry.size));
        save.className = "files-save";
        actions.append(save);
      }
      if (entry.kind === "file" || entry.kind === "dir") {
        actions.append(button("删除", () => requestDelete(path)));
      }
      fragment.append(tr);
    }
    body.replaceChildren(fragment);
    node("empty").hidden = page.entries.length > 0;
    node("prev").disabled = !t.index;
    node("next").disabled = !page.cursor && t.index === t.pages.length - 1;
    setText(node("list-note"), "第 " + page.number + " 页");
    crumbs();
    transferButtons();
    body.closest(".files-scroll").scrollTop = 0;
  }
  async function listPage(path, next = false) {
    const ticket = ++t.listTicket;
    const page = t.pages[t.index];
    node("prev").disabled = node("next").disabled = true;
    setText(node("list-note"), "正在读取目录…");
    try {
      const result = await api.FileList(...args(), path, next ? page.cursor : "");
      if (finished || ticket !== t.listTicket) return;
      t.path = path;
      if (!next) t.pages = [];
      t.pages.push({entries:result.entries || [], cursor:result.cursor, number:next ? page.number + 1 : 1});
      // Opaque guest cursors advance only once; retain recent pages for Back.
      if (t.pages.length > 32) t.pages.shift();
      t.index = t.pages.length - 1;
      message();
      renderPage();
    } catch (err) {
      if (finished || ticket !== t.listTicket) return;
      if (page) renderPage();
      else setText(node("list-note"), "");
      report(err);
    }
  }
  node("prev").onclick = () => {
    if (t.index > 0) { t.index--; renderPage(); }
  };
  node("next").onclick = () => {
    if (t.index < t.pages.length - 1) { t.index++; renderPage(); }
    else if (t.pages[t.index]?.cursor) listPage(t.path, true);
  };
  node("refresh").onclick = () => { if (t.connected) listPage(t.path); };
  function requestDelete(path) {
    if (finished || confirmDelete.open || t.deleting) return;
    node("delete-name").textContent = "/" + path;
    confirmDelete.returnValue = "cancel";
    confirmDelete.querySelector("form").onsubmit = async event => {
      event.preventDefault();
      const confirmed = event.submitter?.value === "delete";
      confirmDelete.close();
      if (finished || !confirmed) return;
      const dir = t.path;
      t.deleting = true;
      try {
        await api.FileDelete(...args(), path);
        if (!finished && t.path === dir) await listPage(dir);
      } catch (err) { report(err); }
      finally { t.deleting = false; }
    };
    confirmDelete.showModal();
  }

  function transferButtons() {
    node("upload").disabled = !!t.transfer;
    for (const b of node("rows").querySelectorAll(".files-save")) b.disabled = !!t.transfer;
  }
  async function transfer(direction, path, expectedSize, dropToken) {
    if (finished || t.transfer) return;
    const upload = direction === "upload";
    t.transfer = {direction};
    transferButtons();
    node("transfer").hidden = false;
    node("cancel").disabled = true;
    node("progress").removeAttribute("value");
    node("speed").textContent = "";
    node("transfer-name").textContent = upload ? "" : path.split("/").at(-1);
    setText(node("transfer-action"), dropToken ? "上传中" : upload ? "选择要上传的文件…" : "选择保存位置…");
    message();
    try {
      let done;
      if (dropToken) done = await api.FileUploadDrop(...args(), path, dropToken);
      else if (upload) done = await api.FileUpload(...args(), path);
      else done = await api.FileDownload(...args(), path, expectedSize);
      if (finished) return;
      if (upload && done && t.path === path) await listPage(path);
      if (!finished && done) message(upload ? "上传完成。" : "下载完成。");
    } catch (err) {
      if (!finished && t.transfer.cancelling && String(err).includes("context canceled")) message("传输已取消。");
      else report(err);
    } finally {
      t.transfer = null;
      if (!finished) {
        node("transfer").hidden = true;
        transferButtons();
      }
    }
  }
  node("upload").onclick = () => { transfer("upload", t.path); };
  function drop(event) {
    if (!t.connected || t.transfer || !dialog.open || node("browser").hidden || !event) return;
    const hit = document.elementFromPoint(event.x, event.y);
    if (!node("browser").querySelector(".files-scroll").contains(hit)) return;
    if (event.count !== 1) { message("请每次拖入一个文件。", true); return; }
    if (event.token) transfer("upload", t.path, undefined, event.token);
  }
  node("cancel").onclick = async () => {
    if (!t.transfer) return;
    t.transfer.cancelling = true;
    node("cancel").disabled = true;
    setText(node("transfer-action"), "正在取消…");
    try { await api.FileCancel(...args()); }
    catch (err) { report(err); }
  };
  function progress(event) {
    if (finished || !t.transfer || event.vm !== t.vm || event.session !== t.session || event.id !== t.id) return;
    node("transfer-name").textContent = event.name;
    const percent = event.total > 0 ? Math.min(100, Math.floor(event.done * 100 / event.total)) : 0;
    node("progress").value = percent;
    node("speed").textContent = percent + "% · " + formatBytes(event.done) + " / " + formatBytes(event.total) + " · " + formatBytes(event.speed) + "/s";
    if (!t.transfer.cancelling) {
      node("cancel").disabled = false;
      setText(node("transfer-action"), t.transfer.direction === "upload" ? "上传中" : "下载中");
    }
  }

  return {session, dialog, start, show, close, drop, progress};
}
