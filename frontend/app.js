"use strict";
const api = window.go.main.App;
const el = id => document.getElementById(id);
let fusionHost = false;
const vmKey = path => fusionHost ? path : path.toLowerCase();
const form = el("settings");
const fields = form.elements;
const machines = new Map();
const cards = new Map();
const runningPhaseLabels = {starting:"未就绪", ready:"已就绪", stopping:"正在停止"};
const stepIcons = {
  pending:   {label:"待执行", path:"M10 3a7 7 0 1 0 0 14a7 7 0 1 0 0-14z M10 6v4l3 2"},
  active:    {label:"进行中", path:"M10 3a7 7 0 1 1-7 7"},
  done:      {label:"已完成", path:"m4.5 10 3.5 3.5 7.5-8"},
  skipped:   {label:"已跳过", path:"m5 5 6 5-6 5z M14.5 5v10"},
  cancelled: {label:"已取消", path:"M10 3a7 7 0 1 0 0 14a7 7 0 1 0 0-14z M5 15 15 5"},
  failed:    {label:"失败", path:"m6 6 8 8 M14 6l-8 8"},
  unrun:     {label:"未执行", path:"M10 4a6 6 0 1 0 0 12a6 6 0 1 0 0-12z"}
};
let selected = "", states = {}, refreshBusy = false, stateRequest = 0;
let hasMachineList = false, refreshRequest = 0, refreshQueued = false;
let networkNotice = "";
let activeOnly = false, formMode = "";

const proxyEditor = createProxyEditor(fields.proxy, el("proxy-eye"), value => {
  const row = machines.get(selected);
  if (!row?.loaded || fields.proxy.disabled) return;
  row.prefs.Proxy = value;
  row.error = ""; save(row); paintForm();
});

// Preserve native paths for VMware, profiles and file I/O.
function displayPath(path = "") {
  return path.replace(/\\\\\?\\UNC\\/gi, "\\\\").replace(/\\\\\?\\(?=[a-z]:\\)/gi, "");
}

const setText = i18n.setText;
const routingRules = createRoutingRulesDialog();
function setRawText(node, text) {
  if (node.textContent !== text) node.textContent = text;
}

function hasSelectedText(node) {
  const selection = window.getSelection();
  return selection && !selection.isCollapsed && selection.containsNode(node, true);
}

function setLiveText(node, text) {
  if (!hasSelectedText(node)) setText(node, text);
}

// Mirrors upstream.Parse so the form can flag typos before starting. The worker remains authoritative.
function proxyKind(raw) {
  let text = (raw || "").trim();
  if (!text) return null;
  if (!text.includes("://")) text = "socks5://" + text;
  const scheme = text.slice(0, text.indexOf("://")).toLowerCase();
  const label = {socks5:"SOCKS5", http:"HTTP CONNECT", connect:"HTTP CONNECT", socks5s:"GONC SOCKS5S"}[scheme];
  if (!label) return {error:"支持 SOCKS5、HTTP CONNECT 和 GONC SOCKS5S"};
  const rest = text.slice(text.indexOf("://") + 3);
  const authority = rest.split(/[/?#]/, 1)[0], tail = rest.slice(authority.length);
  const hostPort = authority.slice(authority.lastIndexOf("@") + 1);
  const match = hostPort.match(/^(\[[\da-f:.]+\]|[^:[\]]+):(\d+)$/i);
  if (!match || (tail && !tail.startsWith("?"))) return {label, error:"请输入有效的上游代理地址和端口"};
  if (+match[2] < 1 || +match[2] > 65535) return {label, error:"上游代理端口无效"};
  if (scheme === "socks5s" && !/[?&]psk=[^&]+/i.test(tail)) return {label, error:"GONC SOCKS5S 需要一个非空的 psk 参数"};
  return {label, secure: scheme === "socks5s"};
}

function paintProxyKind(raw) {
  const kind = proxyKind(raw), chip = el("proxy-kind"), hint = el("proxy-hint");
  chip.hidden = !kind?.label;
  chip.dataset.secure = String(!!kind?.secure);
  setRawText(chip, kind?.label || "");
  hint.hidden = !kind?.error;
  setText(hint, kind?.error || "");
  fields.proxy.setAttribute("aria-invalid", String(!!kind?.error));
}

// Credentials and PSKs never appear in the summary.
function proxyForDisplay(raw) {
  let text = (raw || "").trim();
  for (const [a,b] of proxySecretRanges(text).reverse()) text = text.slice(0,a) + "••••" + text.slice(b);
  return text;
}

function paintConfigSummary(row, state) {
  const summary = el("config-summary");
  summary.hidden = !state?.Running;
  if (summary.hidden) return;
  const p = row.prefs, parts = [
    p.AppProxy?.Enabled ? "按应用代理" : "整机透明代理",
    proxyForDisplay(p.Proxy) || "—",
    p.AllowHostAccess ? "仅主机模式" : "严格隔离",
  ];
  if (p.FakeIP) parts.push("FakeIP");
  if (p.EnableIPv6) parts.push("IPv6");
  if (p.RecordTraffic) parts.push("录制");
  setText(el("config-summary-text"), parts.join(" · "));
}

let needsElevation = false;
function paintForm(fill = false) {
  const row = machines.get(selected);
  el("network-check").hidden = !row || !networkNotice;
  setText(el("network-check"), networkNotice);
  el("network").hidden = !!networkNotice;
  el("config").hidden = !row;
  if (!row) return;
  const vm = row.vm, state = states[row.key];
  const mode = row.key + (state?.Running ? "/active" : "/idle");
  if (mode !== formMode) {
    proxyEditor.hide();
    el("config").open = !state?.Running;
    formMode = mode;
  }
  el("config").classList.toggle("active-config", !!state?.Running);
  setRawText(el("selected-name"), vm.Name);
  setRawText(el("selected-path"), displayPath(vm.Path));
  el("encrypted-note").hidden = !vm.Encrypted;
  const isolated = !row.prefs.AllowHostAccess;
  const switching = vm.NeedsSwitch;
  const needsREST = !networkNotice && (isolated ? vm.RESTConfigured && !vm.IsOwnNetwork : vm.NeedsRESTPassword);
  const problem = vm.Reason || (!isolated && vm.SharedReason);
  const isolatedNetwork = state?.Running && state.IsolatedNetwork || (vm.IsOwnNetwork && vm.CurrentNetwork);
  setText(el("network"), isolated ? (isolatedNetwork ? "专用隔离网络 · "+isolatedNetwork : "启用时将网卡从 "+vm.CurrentNetwork+" 切换到专用隔离网络，对外流量由网关转发。") : switching
    ? "启用时将网卡从 " + vm.CurrentNetwork + " 切换到共享仅主机网络（VMnet1）。"
    : "共享仅主机网络 · " + vm.Network + (vm.MAC ? "　 网卡 " + vm.MAC : ""));
  if (fill) {
    proxyEditor.set(row.prefs.Proxy);
    fields.dns.value = row.prefs.DNS;
    fields.rest.value = row.prefs.RESTPassword || "";
    fields.isolation.value=isolated ? "strict" : "shared";
    fields.fakeIP.checked=!!row.prefs.FakeIP;
    fields.proxyMode.value=row.prefs.AppProxy?.Enabled ? "apps" : "all";
    fields.appAddress.value=row.prefs.AppProxy?.Address || "guestgate.test:3080";
    fields.autoCertificate.checked=!!row.prefs.AppProxy?.AutoCertificate;
    fields.ipv6.checked=!!row.prefs.EnableIPv6;
    fields.recordTraffic.checked=!!row.prefs.RecordTraffic;
    fields.confirmExit.checked=!row.prefs.SkipExitConfirmation;
    // Keep non-default advanced choices visible instead of hiding them in a closed group.
    el("advanced-options").open = !!(row.prefs.FakeIP || row.prefs.SkipExitConfirmation || row.prefs.AppProxy?.AutoCertificate);
  }
  paintProxyKind(row.prefs.Proxy);
  paintConfigSummary(row, state);
  const locked = !row.loaded || row.busy || state?.Running || !row.present;
  const perApp = !!row.prefs.AppProxy?.Enabled;
  el("app-hint").hidden=el("app-options").hidden=!perApp;
  el("whole-hint").hidden=perApp;
  el("cert-choice").hidden=!perApp;
  el("cert-dns-note").hidden=!perApp || !fields.autoCertificate.checked || fields.fakeIP.checked;
  fields.appAddress.required=perApp;
  for (const input of [fields.proxyMode,fields.appAddress,fields.proxy, fields.dns, fields.rest, ...fields.isolation, fields.fakeIP, fields.ipv6, fields.confirmExit, fields.recordTraffic]) input.disabled = !!locked;
  fields.autoCertificate.disabled=!!locked || !perApp;
  routingRules.sync();
  syncPortMappings(row, state);
  el("capture-help").hidden=!row.prefs.RecordTraffic;
  el("switch-note").hidden = !!state?.Running;
  setText(el("switch-note"), isolated
    ? "停止代理后，虚拟机无法直接上外网，也无法直连宿主机端口。"
    : "停止代理后，虚拟机无法直接上外网，仍可访问宿主机对它开放的端口。");
  el("rest-label").hidden = !needsREST;
  setText(el("save-state"), row.saveStatus);
  setText(el("problem"), row.error || problem || "");
  const start = el("start");
  el("uac-note").hidden = !needsElevation || Object.values(states).some(s => s.Running);
  start.hidden = !!state?.Running;
  start.disabled = !!(locked || networkNotice || problem || !row.prefs.Proxy.trim() || (needsREST && !row.prefs.RESTPassword));
  const startLabel = networkNotice ? "启用代理" : isolated ? "启用隔离网络并代理" : switching ? "切换到仅主机网络并启用代理" : "启用代理";
  setText(start, row.busy && !state?.Running && !row.prefs.SkipExitConfirmation ? "正在确认出口 IP…" : startLabel);
}

let activePage = "vm-page";
function showPage(id) {
  const changed = activePage !== id;
  activePage = id;
  for (const page of ["vm-page", "traffic-page", "global-settings", "about-page"]) el(page).hidden = page !== id;
  for (const button of document.querySelectorAll(".sidebar-pages button")) {
    if (button.getAttribute("aria-controls") === id) button.setAttribute("aria-current", "page");
    else button.removeAttribute("aria-current");
  }
  for (const [key, row] of machines) {
    row.tile.setAttribute("aria-pressed", String(id === "vm-page" && key === selected));
  }
  if (changed) document.querySelector(".page-content").scrollTop = 0;
  return changed;
}
el("open-about").onclick = () => showPage("about-page");

function choose(key) {
  if (selected !== key && el("port-map-dialog").open) el("port-map-dialog").close();
  if (selected !== key && el("routing-rules-dialog").open) el("routing-rules-dialog").close();
  proxyEditor.set("");
  selected = key;
  for (const [k,r] of machines) r.tile.setAttribute("aria-pressed",String(activePage === "vm-page" && k === key));
  paintForm(true);
  drawSessions();
}

function save(row) {
  const snapshot = {...row.prefs};
  const revision = ++row.revision;
  row.saveStatus = "正在保存…";
  row.saves = row.saves.catch(()=>{}).then(()=>api.SavePreferences(row.vm.Path,snapshot));
  row.saves.then(()=>{
    if (row.revision===revision) {
      row.saveStatus="配置已保存";
      if (selected===row.key) paintForm();
      setTimeout(()=>{
        if (row.revision!==revision || row.saveStatus!=="配置已保存") return;
        row.saveStatus="";
        if (selected===row.key) paintForm();
      },2000);
    }
  }, e=>{
    if (row.revision===revision) {
      row.saveStatus="保存失败"; row.error=String(e);
      if (selected===row.key) paintForm();
    }
  });
  return row.saves;
}

async function load(row) {
  try {
    const p=await api.LoadPreferences(row.vm.Path);
    if (p) row.prefs=p;
    else {
      const legacy=localStorage.getItem("dns/"+row.key);
      if (legacy) {
        row.prefs.DNS=legacy;
        await save(row);
        localStorage.removeItem("dns/"+row.key);
      }
    }
    row.loaded=true;
  } catch(e) {row.error="读取配置失败："+String(e);}
  if (selected===row.key) paintForm(true);
  if (el("capture-dialog").open && captureRow === row) refreshRecordingLocations();
}

function add(vm,key) {
  const tile=el("vm-tile").content.firstElementChild.cloneNode(true);
  const row={vm,key,tile,present:true,loaded:false,busy:false,error:"",saveStatus:"",
    prefs:{Proxy:"",DNS:"",RESTPassword:"",AllowHostAccess:false},saves:Promise.resolve(),revision:0};
  machines.set(key,row);
  tile.onclick=()=>{
    const changedVM = selected !== key;
    choose(key);
    showPage("vm-page");
    if (changedVM) document.querySelector(".page-content").scrollTop = 0;
  };
  el("machines").append(tile);
  load(row);
  return row;
}

function drawTiles() {
  const names=new Map();
  for (const row of machines.values()) {
    if (row.present || states[row.key]?.Running) names.set(row.vm.Name,1+(names.get(row.vm.Name)||0));
  }
  let count=0,active=0;
  const visible=[];
  for (const row of machines.values()) {
    const {vm,tile,key}=row;
    const state=states[key], running=!!state?.Running;
    if (running) active++;
    tile.hidden=!running && (!row.present || activeOnly);
    if (!running && !row.present) continue;
    count++;
    if (!tile.hidden) visible.push(key);
    if (running) tile.dataset.phase=state.Phase;
    else delete tile.dataset.phase;
    tile.title=displayPath(vm.Path);
    setRawText(tile.querySelector("strong"), vm.Name);
    const willSwitch = !running && !fusionHost && row.loaded && (row.prefs.AllowHostAccess ? !!vm.NeedsSwitch : !vm.IsOwnNetwork);
    const notice = running ? "" : vm.Reason ? "problem" : willSwitch ? "switch" : "";
    if (notice) tile.dataset.notice = notice; else delete tile.dataset.notice;
    const rate = running && state.Phase === "ready" && state.Stats ? " · ↓ " + formatBytes(state.Stats.DownRate) + "/s" : "";
    const idle = (vm.CurrentNetwork || "") + (notice === "problem" ? " · 无法启用" : notice === "switch" ? " · 启用时切换网络" : "");
    setText(tile.querySelector("small"), running ? (runningPhaseLabels[state.Phase] || "") + rate : idle);
    setRawText(tile.querySelector(".tile-path"), names.get(vm.Name)>1 ? displayPath(vm.Path) : "");
  }
  setText(el("count"), hasMachineList ? String(count) : "");
  setText(el("active-count"), String(active));
  el("no-active").hidden=!hasMachineList || !activeOnly || active>0;
  if (!visible.includes(selected) && (selected || visible.length)) choose(visible[0] || "");
}

function createCard(key,state) {
  const card=i18n.register(el("session").content.firstElementChild.cloneNode(true));
  const list=card.querySelector("ol");
  state.Steps.forEach((_,i)=>{
    const line=el("setup-step").content.firstElementChild.cloneNode(true);
    line.querySelector(".step-no").textContent=String(i+1);
    list.append(line);
  });
  card.querySelector(".stop").onclick=async()=>{
    const row=machines.get(key);
    card.querySelector(".stop").disabled=true;
    try {await api.StopVM(row?.vm.Path || key);await updateStates();}
    catch(e){setText(card.querySelector(".session-error"),String(e));card.querySelector(".stop").disabled=false;}
  };
  const probe=card.querySelector(".probe-upstream");
  probe.onclick=async()=>{
    const error=card.querySelector(".session-error");
    error.textContent="";
    probe.dataset.sending="true";
    probe.disabled=true;
    setText(probe,"探测中…");
    try {await api.ProbeUpstream(machines.get(key)?.vm.Path || key);await updateStates();}
    catch(e){setText(error,"无法发起探测："+String(e));}
    finally {
      delete probe.dataset.sending;
      if (states[key]) showTelemetry(card,states[key]);
    }
  };
  bindSessionControls(card,key);
  cards.set(key,card);
  el("sessions").prepend(card);
  return card;
}

function formatBytes(bytes) {
  const units = ["B", "KiB", "MiB", "GiB", "TiB"];
  let level = 0;
  while (bytes >= 1024 && level < units.length - 1) { bytes /= 1024; level++; }
  return bytes.toFixed(level && bytes < 100 ? 1 : 0) + " " + units[level];
}

function showTelemetry(card, state) {
  const panel = card.querySelector(".telemetry"), stats = state.Stats;
  panel.hidden = !state.Running || state.Phase !== "ready" || !stats?.Server;
  if (panel.hidden) return;
  for (const [name, key] of [["up","Up"], ["down","Down"]]) {
    setLiveText(panel.querySelector("."+name+"-rate"), formatBytes(stats[key+"Rate"]) + "/s");
    setLiveText(panel.querySelector("."+name+"-total"), "累计 " + formatBytes(stats[key+"Bytes"]));
  }
  setRawText(panel.querySelector(".server-address"), stats.Server);
  const health = stats.Health;
  const probe = panel.querySelector(".probe-upstream");
  const probing = !!stats.Probing || !!probe.dataset.sending;
  probe.disabled = probing || stats.IPv6 === "probing";
  setText(probe, probing ? "探测中…" : "探测上游代理");
  for (const row of panel.querySelectorAll("[data-check]")) {
    if (row.dataset.check === "IPv6") {
      row.hidden = !stats.IPv6;
      row.dataset.state = stats.IPv6 || "pending";
      setText(row.querySelector("b"), {ok:"已启用", error:"探测未通过", probing:"探测中"}[stats.IPv6] || "");
      continue;
    }
    const key = row.dataset.check, result = health?.[key];
    const labels = {ok:key === "Service" ? "正常" : "可用", error:key === "Service" ? "异常" : "探测失败", unsupported:"不支持", blocked:"未执行", probing:"探测中"};
    row.dataset.state = probing ? "probing" : result?.State || "pending";
    setText(row.querySelector("b"), labels[row.dataset.state] || "未探测");
    setText(row.querySelector("small"), probing ? "" : result?.Detail || (result?.State === "blocked" ? "上游代理服务检查失败" : ""));
  }
  const checked = !probing && health?.CheckedAt ? "上次探测 " + new Date(health.CheckedAt * 1000).toLocaleTimeString(document.documentElement.lang,{hour12:false}) + " · " : "";
  setLiveText(panel.querySelector(".check-note"), checked + (stats.Server.startsWith("http://") ? "TCP 探测目标 " : "TCP / UDP 探测目标 ") + stats.DNS + ":53");
  setLiveText(panel.querySelector(".dial-error"), stats.LocalTCPError ? "本机 TCP 连接异常 · " + stats.LocalTCPError : "");
}

function drawSessions() {
  for (const [key,state] of Object.entries(states)) {
    const row=machines.get(key), vm=row?.vm;
    const card=cards.get(key) || createCard(key,state);
    card.hidden=key!==selected;
    if (card.hidden) continue;
    const setup = card.querySelector(".setup");
    if (card.dataset.phase !== state.Phase) setup.open = state.Phase === "starting" || state.Phase === "error";
    card.dataset.phase=state.Phase;
    const badge = card.querySelector(".phase-badge");
    const phaseLabel = state.Phase === "error" ? "出错" : state.Running ? runningPhaseLabels[state.Phase] || "" : "";
    badge.hidden = !phaseLabel;
    setText(badge, phaseLabel);
    setRawText(card.querySelector("h3"), vm?.Name || key.split(/[\\/]/).pop());
    setRawText(card.querySelector(".path"), displayPath(vm?.Path || key));
    const done=state.Steps.filter(s=>s.State==="done" || s.State==="skipped").length;
    paintSessionControls(card,state);
    card.querySelector(".isolation-status").hidden = !(state.Running && state.Phase === "ready");
    setText(card.querySelector(".isolation-status span"), state.IsolatedNetwork ? (state.Stats?.AppEndpoint ? "专用隔离网络 · 按应用代理" : "专用隔离网络 · 对外连接经上游代理") : "共享仅主机网络 · 可直连宿主机开放的端口");
    const help = card.querySelector(".guest-help");
    help.hidden = !(state.Phase === "starting" && state.ShowGuestHelp);
    if (!help.hidden) {
      const family = vm?.GuestOSFamily || "other";
      for (const tip of help.querySelectorAll("[data-os]")) tip.hidden = tip.dataset.os !== family;
    }
    setText(setup.querySelector("summary"), "启动步骤 · " + done + "/" + state.Steps.length);
    setText(card.querySelector(".summary"), state.Phase === "ready" ? "" : state.Status);
    showTelemetry(card,state);
    const stop=card.querySelector(".stop");
    stop.hidden=!state.Running;stop.disabled=state.Phase==="stopping";
    setText(stop, stop.disabled ? "正在停止…" : "停止代理");
    state.Steps.forEach((step,i)=>{
      const node=card.querySelector("ol").children[i];
      const status = step.State==="pending" && !state.Running ? "unrun" : step.State;
      if (node.dataset.state !== status) {
        node.dataset.state = status;
        const icon = node.querySelector(".step-state");
        const {label, path} = stepIcons[status];
        i18n.setAttribute(icon,"title",label);
        i18n.setAttribute(icon,"aria-label",label);
        icon.querySelector("path").setAttribute("d", path);
      }
      setText(node.children[1], step.Title);
      let plannedSwitch = "";
      if (!fusionHost && !networkNotice && i === 1 && vm && step.State === "pending" && (row.prefs.AllowHostAccess ? vm.NeedsSwitch : !vm.IsOwnNetwork)) {
        const current = (vm.CurrentNetwork || "当前网络").replace(/^vmnet/i, "VMnet");
        const target = row.prefs.AllowHostAccess ? "共享仅主机网络（VMnet1）" : "专用隔离网络";
        plannedSwitch = "将把虚拟机网卡从 " + current + " 切换到" + target + "。";
      }
      setLiveText(node.children[3], step.Detail || plannedSwitch);
    });
  }
}

form.oninput=()=>{
  const row=machines.get(selected);
  if (!row?.loaded) return;
  const AppProxy={Enabled:fields.proxyMode.value==="apps",Address:fields.appAddress.value.trim(),AutoCertificate:fields.autoCertificate.checked};
  row.prefs={...row.prefs,AppProxy,DNS:fields.dns.value,RESTPassword:fields.rest.value,AllowHostAccess:fields.isolation.value==="shared",FakeIP:fields.fakeIP.checked,EnableIPv6:fields.ipv6.checked,SkipExitConfirmation:!fields.confirmExit.checked,RecordTraffic:fields.recordTraffic.checked};
  row.error=""; save(row);paintForm();
};
el("export-ca").onclick=async()=>{
  const button=el("export-ca"), result=el("capture-result");
  button.disabled=true;
  try {
    const upgrade=await api.HostCANeedsUpgrade();
    if(upgrade){
      const dialog=el("upgrade-ca");
      dialog.returnValue="";
      const closed=new Promise(resolve=>dialog.addEventListener("close",resolve,{once:true}));
      dialog.showModal();
      await closed;
      if(dialog.returnValue!=="upgrade")return;
    }
    const path=await api.ExportHostCA(upgrade); setText(result,"所有虚拟机共用此证书："+displayPath(path)); }
  catch(e){setText(result,String(e));}
  finally{button.disabled=false;}
};
let captureRow, locationRequest = 0;
function showCaptureSettings() {
  captureRow = machines.get(selected);
  setText(el("capture-result"), "");
  setText(el("capture-storage-status"), "");
  if (captureRow) setRawText(el("capture-target"), captureRow.vm.Name + " · " + displayPath(captureRow.vm.Path));
  else setText(el("capture-target"), "选择一台虚拟机后，可设置它的录制位置。");
  el("capture-dialog").showModal();
  refreshRecordingLocations();
}
async function refreshRecordingLocations() {
  const row = captureRow, ticket = ++locationRequest;
  const root = row?.prefs.RecordingRoot || "";
  el("open-recordings").disabled = el("choose-recordings").disabled = true;
  el("reset-recordings").hidden = el("legacy-recordings").hidden = true;
  el("capture-location-help").hidden = !row;
  setText(el("capture-directory"), row ? "正在读取目录…" : "");
  if (!row?.loaded) {
    if (row?.error) setText(el("capture-directory"), row.error);
    return;
  }
  try {
    const paths = await api.RecordingLocations(row.vm.Path, root);
    if (ticket !== locationRequest) return;
    el("capture-directory").textContent = displayPath(paths.Directory);
    el("legacy-recordings").hidden = !paths.Legacy;
    el("legacy-recordings").title = displayPath(paths.Legacy || "");
    el("open-recordings").disabled = false;
  } catch (e) {
    if (ticket === locationRequest) setText(el("capture-directory"), String(e));
  } finally {
    if (ticket === locationRequest) {
      el("choose-recordings").disabled = false;
      el("reset-recordings").hidden = !root;
    }
  }
}
async function changeRecordingLocation(reset) {
  const row = captureRow;
  if (!row?.loaded) return;
  el("choose-recordings").disabled = el("reset-recordings").disabled = true;
  setText(el("capture-storage-status"), "");
  const previous = row.prefs.RecordingRoot || "";
  try {
    const root = reset ? "" : await api.ChooseRecordingRoot(row.vm.Path, previous);
    if ((!reset && !root) || root === previous) return;
    row.prefs.RecordingRoot = root;
    try { await save(row); }
    catch (e) { row.prefs.RecordingRoot = previous; throw e; }
    if (captureRow === row) setText(el("capture-storage-status"), "已保存，下次录制使用此位置。");
  } catch (e) {
    if (captureRow === row) setText(el("capture-storage-status"), String(e));
  } finally {
    if (captureRow === row) {
      el("reset-recordings").disabled = false;
      refreshRecordingLocations();
    }
  }
}
el("choose-recordings").onclick = () => changeRecordingLocation(false);
el("reset-recordings").onclick = () => changeRecordingLocation(true);
async function openRecordingLocation(legacy) {
  const row = captureRow;
  if (!row) return;
  try {
    if (legacy) await api.OpenLegacyRecordings(row.vm.Path);
    else await api.OpenRecordings(row.vm.Path, row.prefs.RecordingRoot || "");
  } catch (e) {
    if (captureRow === row) setText(el("capture-storage-status"), String(e));
  }
}
el("open-recordings").onclick = () => openRecordingLocation(false);
el("legacy-recordings").onclick = () => openRecordingLocation(true);
form.onsubmit=async event=>{
  event.preventDefault();
  const row=machines.get(selected);
  if (!row || el("start").disabled) return;
  proxyEditor.hide();
  row.busy=true;row.error="";paintForm();
  try {
    await save(row);
    // A refresh may invalidate this machine while its profile is being saved.
    if (networkNotice || !row.present || row.vm.Reason || (row.prefs.AllowHostAccess && row.vm.SharedReason)) return;
    await api.StartVMWithHostAccess(row.vm.Path,row.prefs.Proxy,row.prefs.DNS,row.prefs.RESTPassword,!!row.prefs.AllowHostAccess);
    await updateStates();
    if (activePage === "vm-page" && selected === row.key) cards.get(row.key)?.scrollIntoView({block:"nearest"});
  } catch(e){row.error=String(e);}
  finally {row.busy=false;paintForm();}
};

function showMachineList(vms) {
  const message=el("message");
  const found=new Set();
  for (const vm of vms || []) {
    const key=vmKey(vm.Path);found.add(key);
    const row=machines.get(key) || add(vm,key);
    row.vm=vm;row.present=true;
    if (!row.loaded && row.error) {row.error="";load(row);}
  }
  for (const row of machines.values()) row.present=found.has(row.key);
  hasMachineList=true;
  drawTiles();paintForm();drawSessions();
  message.dataset.state=found.size ? "ready" : "empty";
  setText(message,found.size ? "" : "没有运行中的虚拟机。请在 VMware 中启动后刷新。");
  el("machines").setAttribute("aria-busy","false");
}

window.runtime.EventsOn("guestgate:running-machines", (request, vms) => {
  if (request === refreshRequest && refreshBusy) showMachineList(vms);
});

async function refresh() {
  if (refreshBusy) {
    refreshQueued=true;
    return;
  }
  const request=++refreshRequest;
  const button=el("refresh"), message=el("message"), list=el("machines");
  refreshBusy=button.disabled=true;
  if (!fusionHost) {
    networkNotice="正在检查虚拟网络…";
    paintForm();
  }
  const loading = hasMachineList ? "正在刷新虚拟机列表" : "正在加载虚拟机列表";
  i18n.setAttribute(button,"title",loading);
  i18n.setAttribute(button,"aria-label",loading);
  list.setAttribute("aria-busy","true");
  message.dataset.state="loading";
  setText(message,hasMachineList ? "正在刷新虚拟机列表…" : "正在查找运行中的虚拟机…");
  try {
    const vms=fusionHost ? await api.Machines() : await api.RefreshMachines(request);
    networkNotice="";
    showMachineList(vms);
  } catch(e){
    message.dataset.state="error";
    if (!fusionHost) {
      networkNotice="虚拟网络检查未完成，请刷新重试。";
      paintForm();
    }
    setText(message,(hasMachineList ? "刷新未完成，保留已读取的列表。" : "无法获取虚拟机列表。")+String(e));
  } finally {
    list.setAttribute("aria-busy","false");
    refreshBusy=button.disabled=false;
    const label = message.dataset.state === "error" ? "重新加载虚拟机列表" : "刷新虚拟机列表";
    i18n.setAttribute(button,"title",label);
    i18n.setAttribute(button,"aria-label",label);
    if (refreshQueued) {
      refreshQueued=false;
      refresh();
    }
  }
}

async function updateStates() {
  const ticket=++stateRequest;
  const next=await api.States();
  if (ticket!==stateRequest) return;
  const sessionEnded=Object.entries(next).some(([key,s])=>states[key]?.Running && !s.Running);
  states=next;syncConnectionDialog();syncFileManager();drawSessions();drawTiles();paintForm();
  if (sessionEnded) refresh();
}

async function poll() {
  const message=el("session-message");
  try {await updateStates();message.hidden=true;}
  catch(e){message.hidden=false;setText(message, "无法读取会话状态："+String(e));}
  finally {setTimeout(poll,650);}
}
el("refresh").onclick=refresh;
el("about-version").textContent=el("app-version").textContent;
for (const link of document.querySelectorAll('[aria-haspopup="dialog"][aria-controls]')) {
  link.onclick=event=>{
    event.preventDefault();
    if (link.getAttribute("aria-controls") === "capture-dialog") { showCaptureSettings(); return; }
    if (link.getAttribute("aria-controls") === "routing-rules-dialog") { routingRules.open(selected); return; }
    if (link.getAttribute("aria-controls") === "port-map-dialog") { openPortMappings(selected); return; }
    el(link.getAttribute("aria-controls")).showModal();
  };
}
el("about-project").onclick=event=>{
  event.preventDefault();
  window.runtime.BrowserOpenURL(event.currentTarget.href);
};
function filterSessions(value) {
  activeOnly=value;
  el("all-vms").setAttribute("aria-pressed",String(!value));
  el("active-vms").setAttribute("aria-pressed",String(value));
  drawTiles();
}
el("all-vms").onclick=()=>filterSessions(false);
el("active-vms").onclick=()=>filterSessions(true);

function showCleanup(report) {
  const dialog=el("closing");
  if (!dialog.open) dialog.showModal();
  const items=Object.entries(report.Sessions).map(([key,status])=>{
    const row=machines.get(key);
    const item=document.createElement("li"), name=document.createElement("strong");
    const path=document.createElement("small"), detail=document.createElement("p");
    name.textContent=row?.vm.Name || key.split(/[\\/]/).pop();
    path.className="path";path.textContent=displayPath(row?.vm.Path || key);
    setText(detail,status);
    item.append(name,path,detail);
    return item;
  });
  el("close-list").replaceChildren(...items);
  const failed=report.Done && report.Failed;
  setText(el("close-title"),failed ? "退出清理遇到问题" : "正在退出 GuestGate");
  setText(el("close-note"),failed ? "工作进程已退出，请查看下方错误。" :
    report.Done ? "清理已完成。" : "正在结束代理会话，完成后窗口会自动关闭。");
  el("close-finish").hidden=!failed;
}
el("closing").oncancel=event=>event.preventDefault();
el("close-finish").onclick=()=>window.runtime.Quit();
window.runtime.EventsOn("guestgate:closing",showCleanup);
initPortMappings();
initRouteDialog();
initConnectionDialog();
initFileManager();
async function initialize() {
  const env = await window.runtime.Environment();
  fusionHost = env.platform === "darwin";
  if (env.platform === "windows") {
    needsElevation = !(await api.Elevated());
    el("ca-uac-note").hidden = !needsElevation;
  }
  if (fusionHost) {
    document.body.classList.add("fusion-host");
    setText(el("encrypted-note"), "此虚拟机已加密。启用时 macOS 可能请求授权读取 Fusion 为它保存的密码。");
    setText(el("guide-network"), "将 Fusion 虚拟机的唯一网卡接到专用隔离网络或共享仅主机网络，切断原来的外网连接。");
  }
  refresh();
  poll();
}
initialize().catch(e => setText(el("message"), "初始化界面失败：" + e));
