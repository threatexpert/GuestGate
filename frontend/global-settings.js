"use strict";
{
  const page = el("global-settings");
  const editor = el("global-fields");
  const inputs = editor.elements;
  const categories = page.querySelectorAll("[data-section]");
  const numbers = ["batchSize", "batchDelay", "queryTimeout", "localTimeout"];
  let view, dirty = false, saving = false, revision = 0;

  function status(message, error = false) {
    setText(el("prefs-error"), message);
    el("prefs-error").dataset.error = String(error);
  }

  function selectCategory(id) {
    for (const button of categories) {
      const selected = button.dataset.section === id;
      button.setAttribute("aria-pressed", String(selected));
      el(button.getAttribute("aria-controls")).hidden = !selected;
    }
    editor.scrollTop = 0;
  }
  for (const button of categories) button.onclick = () => selectCategory(button.dataset.section);

  function showValues(s) {
    inputs.language.value = s.language || "system";
    inputs.dns.value = s.dns;
    inputs.cnSites.value = s.cnSites.join("\n");
    inputs.otherSites.value = s.otherSites.join("\n");
    for (const key of numbers) inputs[key].value = s[key];
    const select = inputs.lanAddress;
    const automatic = new Option("", "");
    setText(automatic, "自动选择本机地址");
    select.replaceChildren(automatic);
    for (const nic of view.LANAddresses || []) {
      select.add(new Option(nic.Address + " · " + nic.Interface, nic.Address));
    }
    if (s.lanAddress && !Array.from(select.options).some(o => o.value === s.lanAddress)) {
      const offline = new Option("", s.lanAddress);
      setText(offline, s.lanAddress + " · 当前离线");
      select.add(offline);
    }
    select.value = s.lanAddress;
  }
  function setEditable(enabled) {
    for (const input of editor.elements) input.disabled = !enabled;
    el("prefs-save").disabled = !enabled;
  }
  function hint(dns) {
    i18n.setAttribute(fields.dns, "placeholder", "可留空，默认使用 " + dns);
  }
  function applySettings(v) {
    i18n.apply(v.Values.language, v.SystemLanguage);
    hint(v.Values.dns);
  }
  api.GlobalSettings().then(v => { if (!revision) applySettings(v); }).catch(() => {});

  function setDirty(value) {
    dirty = value;
    el("prefs-cancel").disabled = !value;
  }
  editor.oninput = () => {
    setDirty(true);
    status("");
  };
  el("open-settings").onclick = async () => {
    const changed = showPage("global-settings");
    if (saving || dirty || (!changed && view)) return;
    const ticket = ++revision;
    view = null;
    editor.reset();
    setEditable(false);
    el("prefs-reset").disabled = true;
    status("");
    setText(el("prefs-path"), "正在读取设置…");
    try {
      const data = await api.GlobalSettings();
      if (revision !== ticket) return;
      view = data;
      applySettings(data);
      showValues(data.Values);
      el("prefs-path").textContent = data.Path;
      el("prefs-reset").disabled = false;
      if (data.LoadError) {
        status(data.LoadError + "。可恢复默认值后保存。", true);
      } else {
        setEditable(true);
      }
    } catch (err) {
      if (revision === ticket) {
        el("prefs-path").textContent = "";
        status("无法读取设置 · " + err, true);
      }
    }
  };
  el("prefs-reset").onclick = () => {
    setDirty(true);
    showValues(view.Defaults);
    setEditable(true);
    status("已填入全部默认值，保存后生效。");
  };
  el("prefs-cancel").onclick = () => {
    showValues(view.Values);
    setEditable(!view.LoadError);
    setDirty(false);
    status(view.LoadError || "", true);
  };
  editor.onsubmit = async e => {
    e.preventDefault();
    if (!view || saving || el("prefs-save").disabled) return;
    for (const input of editor.elements) {
      if (!input.validity.valid) {
        selectCategory(input.closest("section").id.slice("prefs-".length));
        input.setCustomValidity(i18n.translate(input.validity.valueMissing ? "此项为必填项。" : "请输入范围内的有效数值。"));
        input.reportValidity();
        input.setCustomValidity("");
        return;
      }
    }
    const lines = key => inputs[key].value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
    const draft = {language: inputs.language.value, dns: inputs.dns.value.trim(), lanAddress: inputs.lanAddress.value,
      cnSites: lines("cnSites"), otherSites: lines("otherSites")};
    for (const key of numbers) draft[key] = inputs[key].valueAsNumber;
    saving = true;
    setEditable(false);
    el("prefs-cancel").disabled = el("prefs-reset").disabled = true;
    try {
      await api.SaveGlobalSettings(draft);
      view.Values = draft;
      applySettings(view);
      view.LoadError = "";
      setDirty(false);
      status("设置已保存。");
    } catch (err) {
      status("保存失败 · " + err, true);
    } finally {
      saving = false;
      setEditable(true);
      el("prefs-reset").disabled = false;
      el("prefs-cancel").disabled = !dirty;
    }
  };
}
