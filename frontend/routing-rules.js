"use strict";

function createRoutingRulesDialog() {
  const dialog = el("routing-rules-dialog"), block = el("rules-block"), direct = el("rules-direct");
  const copy = el("copy-route-rules"), save = el("rules-save"), close = el("rules-close");
  const loadFile = el("rules-import"), exportFile = el("rules-export"), status = el("rules-status");
  let row, session, busy = false, initial;

  function fill(lists) {
    block.value = lists.Block;
    direct.value = lists.Direct;
  }
  function draft() { return {Block:block.value, Direct:direct.value}; }
  function sync() {
    if (!dialog.open) return;
    const state = states[row.key];
    const active = state?.Running ? state.SessionID : "";
    if (active !== session && !busy) { dialog.close(); return; }
    const locked = busy || row.busy || (!row.present && !state?.Running) || (state?.Running && state.Phase !== "ready");
    block.readOnly = direct.readOnly = !!locked;
    save.disabled = locked || (initial.Block === block.value && initial.Direct === direct.value);
    loadFile.disabled = el("rules-paste").disabled = !!locked;
    copy.disabled = exportFile.disabled = busy || (!block.value && !direct.value);
    close.disabled = busy;
    el("rules-running").hidden = !states[row.key]?.Running;
  }

  let validationTimer, revision = 0;
  function resetStatus() {
    clearTimeout(validationTimer);
    revision++;
    delete status.dataset.error;
    block.removeAttribute("aria-invalid");
    direct.removeAttribute("aria-invalid");
    setText(status, "");
  }
  function showError(err) {
    const message = String(err?.message || err).replace(/^Error:\s*/, "");
    status.dataset.error = "true";
    if (message.startsWith("阻断列表")) block.setAttribute("aria-invalid", "true");
    if (message.startsWith("宿主机直连列表")) direct.setAttribute("aria-invalid", "true");
    setText(status, message);
  }

  async function run(action) {
    if (busy) return;
    busy = true;
    sync();
    resetStatus();
    try { await action(); }
    catch (err) { showError(err); }
    finally { busy = false; sync(); }
  }
  // Use the same parser as save/export. Editing a draft never updates live rules.
  block.oninput = direct.oninput = () => {
    resetStatus();
    sync();
    const ticket = revision;
    validationTimer = setTimeout(async () => {
      if (!dialog.open || ticket !== revision) return;
      try { await api.RoutingText(draft()); }
      catch (err) {
        if (dialog.open && ticket === revision) showError(err);
      }
    }, 300);
  };
  close.onclick = () => dialog.close();
  dialog.oncancel = event => { if (busy) event.preventDefault(); };
  copy.onclick = () => run(async () => {
    await window.runtime.ClipboardSetText(await api.RoutingText(draft()));
    setText(status, "已复制。");
  });
  el("rules-paste").onclick = () => run(async () => {
    const raw = await window.runtime.ClipboardGetText();
    if (!raw.trim()) { setText(status, "剪贴板为空。"); return; }
    fill(await api.RoutingLists(raw));
    setText(status, "已导入，保存后生效。");
  });
  loadFile.onclick = () => run(async () => {
    const lists = await api.ImportRoutingRules();
    if (lists) {
      fill(lists);
      setText(status, "已导入，保存后生效。");
    }
  });
  exportFile.onclick = () => run(async () => {
    if (await api.ExportRoutingRules(draft())) setText(status, "规则已导出。");
  });
  el("routing-rules-form").onsubmit = event => {
    event.preventDefault();
    if (save.disabled) return;
    return run(async () => {
      const current = row, id = session, rules = await api.RoutingText(draft());
      current.saves = current.saves.catch(() => {}).then(async () => {
        await api.SaveRoutingRules(current.vm.Path, id, {...current.prefs, RouteRules:rules});
        current.prefs.RouteRules = rules;
        current.saveStatus = "配置已保存";
      });
      await current.saves;
      dialog.close();
      paintForm();
    });
  };
  return {
    open(key) {
      const target = machines.get(key);
      if (!target?.loaded || busy) return;
      row = target;
      const perApp=!!row.prefs.AppProxy?.Enabled;
      for (const id of ["rules-general","rules-block-help","rules-direct-off","rules-direct-on"]) el(id).hidden=perApp;
      el("rules-app-help").hidden=!perApp;
      session = states[key]?.Running ? states[key].SessionID : "";
      setRawText(el("rules-vm"), row.vm.Name + " · " + displayPath(row.vm.Path));
      initial = {Block:"", Direct:""};
      fill(initial);
      dialog.showModal();
      return run(async () => {
        initial = await api.RoutingLists(row.prefs.RouteRules || "");
        fill(initial);
      });
    },
    sync
  };
}
