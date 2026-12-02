"use strict";

let mappingEditor;

function addMappingRow(line = "") {
  const container = el("port-map-rows");
  const row = container.insertRow();
  function field(title, input) {
    i18n.setAttribute(input, "aria-label", title);
    row.insertCell().append(input);
    return input;
  }
  const match = /^(tcp|udp)\s+(?:([^:\s]+):)?(\d+):(\d+)$/i.exec(line.trim());
  if (line && !match) {
    // Older versions saved on each keystroke, including incomplete rules.
    const raw = field("原有规则", document.createElement("input"));
    raw.parentElement.colSpan = 4;
    raw.value = line;
    row.readRule = () => raw.value.trim();
  } else {
    const protocol = field("协议", document.createElement("select"));
    for (const name of ["TCP", "UDP"]) protocol.add(new Option(name, name));
    protocol.value = match ? match[1].toUpperCase() : "TCP";
    const address = field("监听地址", document.createElement("input"));
    address.placeholder = "127.0.0.1";
    address.value = match?.[2] || "";
    function port(title, value) {
      const input = field(title, document.createElement("input"));
      Object.assign(input, {type:"number", min:"1", max:"65535", required:true, value:value || ""});
      return input;
    }
    const host = port("宿主机端口", match?.[3]);
    const guest = port("虚拟机端口", match?.[4]);
    row.readRule = () => {
      const ip = address.value.trim();
      return protocol.value + " " + (ip ? ip + ":" : "") + host.value + ":" + guest.value;
    };
  }
  const remove = document.createElement("button");
  remove.type = "button";
  setText(remove, "删除");
  i18n.setAttribute(remove, "aria-label", "删除映射");
  remove.onclick = () => row.remove();
  row.insertCell().append(remove);
  return row;
}

function openPortMappings(key) {
  const row = machines.get(key);
  if (!row?.loaded) return;
  mappingEditor = {row, session:states[key]?.Running ? states[key].SessionID : "", saving:false};
  el("port-map-rows").replaceChildren();
  for (const line of (row.prefs.PortMappings || "").split("\n").filter(s => s.trim())) addMappingRow(line);
  setRawText(el("port-map-vm"), row.vm.Name);
  setText(el("port-map-status"), "");
  el("port-map-dialog").showModal();
  syncPortMappings(row, states[key]);
}

function syncPortMappings(row, state) {
  if (mappingEditor?.row !== row || !el("port-map-dialog").open) return;
  const current = state?.Running ? state.SessionID : "";
  if (current !== mappingEditor.session && !mappingEditor.saving) {
    el("port-map-dialog").close();
    return;
  }
  const transitioning = row.busy || (!row.present && !state?.Running) || (state?.Running && state.Phase !== "ready");
  el("port-map-fields").disabled = mappingEditor.saving;
  el("port-map-apply").disabled = mappingEditor.saving || !!transitioning;
  el("port-map-close").disabled = mappingEditor.saving;
  if (transitioning && !mappingEditor.saving) setText(el("port-map-status"), "会话正在切换，请稍后重试。");
}

function initPortMappings() {
  const dialog = el("port-map-dialog");
  el("port-map-add").onclick = () => addMappingRow().querySelector("input").focus();
  el("port-map-close").onclick = () => dialog.close();
  dialog.oncancel = event => { if (mappingEditor?.saving) event.preventDefault(); };
  el("port-map-form").onsubmit = async event => {
    event.preventDefault();
    if (el("port-map-apply").disabled) return;
    const editor = mappingEditor, row = editor.row;
    const rules = Array.from(el("port-map-rows").children, item => item.readRule()).join("\n");
    editor.saving = true;
    syncPortMappings(row, states[row.key]);
    setText(el("port-map-status"), "正在应用…");
    try {
      row.saves = row.saves.catch(() => {}).then(() =>
        api.SavePortMappings(row.vm.Path, editor.session, {...row.prefs, PortMappings:rules}));
      await row.saves;
      row.prefs.PortMappings = rules;
      row.saveStatus = "配置已保存";
      dialog.close();
    } catch (err) {
      setText(el("port-map-status"), String(err));
    } finally {
      editor.saving = false;
      paintForm();
    }
  };
}
