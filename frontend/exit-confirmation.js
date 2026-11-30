"use strict";
{
  const dialog = el("exit-dialog"), cancel = el("exit-cancel"), approve = el("exit-approve");
  let currentID = "", revision = 0, closing = false, pending = false;

  function showLocalProbe(row, probe) {
    row.hidden = !probe;
    if (!probe) return;
    row.dataset.state = probe.State;
    setText(row.querySelector("dt span"), probe.Address ? "（" + probe.Address + "）" : "");
    const labels = {risk: "存在泄露风险", clear: "未发现风险", skipped: "未检测"};
    setText(row.querySelector("strong"), labels[probe.State] || "未检测");
    i18n.setAttribute(row,"title",probe.Detail || "");
    setText(row.querySelector("small"), probe.State === "skipped" ? probe.Detail : "");
  }

  async function refreshPrompt() {
    const ticket = ++revision;
    try {
      const prompt = await api.PendingExitConfirmation();
      if (closing || ticket !== revision) return;
      if (!prompt) {
        currentID = "";
        if (dialog.open) dialog.close();
        return;
      }
      const fresh = prompt.ID !== currentID;
      pending = !!prompt.Pending;
      const comparison = el("exit-comparison");
      setText(comparison, prompt.Comparison);
      comparison.classList.toggle("is-pending", pending);
      comparison.classList.toggle("exit-warning", !!prompt.Mismatch);
      setText(approve, pending ? "等待检测完成…" : (prompt.Switching ? "确认断开旧连接并切换" : "确认并启用代理"));
      const list = el("exit-observations");
      if (fresh) list.replaceChildren();
      for (const o of (prompt.Observations || []).slice(list.children.length)) {
        const li = document.createElement("li");
        li.textContent = o.Source + " · " + o.IP;
        list.append(li);
      }
      showLocalProbe(el("exit-loopback"), prompt.Loopback);
      showLocalProbe(el("exit-lan"), prompt.LAN);
      const skipNote = el("exit-local-skip");
      setText(skipNote, prompt.LocalSkipReason ? "已跳过 · " + prompt.LocalSkipReason : "");
      skipNote.hidden = !prompt.LocalSkipReason;
      el("exit-local-risk").hidden = !prompt.LocalSkipReason && !prompt.Loopback && !prompt.LAN;
      if (!fresh) {
        if (!cancel.disabled) approve.disabled = pending;
        return;
      }
      currentID = prompt.ID;
      const vm = machines.get(vmKey(prompt.VM))?.vm;
      setRawText(el("exit-machine"), vm?.Name || prompt.VM.split(/[\\/]/).pop());
      setRawText(el("exit-path"), displayPath(prompt.VM));
      setText(el("exit-title"), prompt.Switching ? "确认新上游的出口 IP" : "确认出口 IP");
      setText(el("exit-ip"), prompt.IP);
      setText(el("exit-location"), prompt.Location);
      setRawText(el("exit-server"), prompt.Server);
      setText(el("exit-source"), prompt.Source);
      setText(el("exit-error"), "");
      cancel.disabled = false;
      approve.disabled = pending;
      if (!dialog.open) dialog.showModal();
      cancel.focus();
    } catch (e) {
      if (ticket === revision && !closing) {
        const message = dialog.open ? el("exit-error") : el("session-message");
        message.hidden = false;
        setText(message, "读取出口确认信息失败 · "+String(e));
      }
    }
  }

  async function answer(approved) {
    if (!currentID || closing || cancel.disabled || (approved && approve.disabled)) return;
    const id = currentID;
    approve.disabled = cancel.disabled = true;
    try { await api.AnswerExitConfirmation(id, approved); }
    catch (e) {
      if (currentID === id && !closing) {
        cancel.disabled = false;
        approve.disabled = pending;
        setText(el("exit-error"), "提交选择失败 · "+String(e));
      }
    }
  }
  approve.onclick = () => answer(true);
  cancel.onclick = () => answer(false);
  dialog.oncancel = event => { event.preventDefault(); answer(false); };
  window.runtime.EventsOn("guestgate:exit-confirmation", refreshPrompt);
  window.runtime.EventsOn("guestgate:closing", () => {
    closing = true;
    if (dialog.open) dialog.close();
  });
  refreshPrompt();
}
