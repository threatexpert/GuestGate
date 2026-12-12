"use strict";

let openTrafficAnalysis;
{
  const field = id => el("traffic-" + id);
  const body = field("body"), list = field("list-dialog"), editor = field("list");
  let row, session, offset = 0, target = "", revision = 0, timer, busy = false;
  const active = () => activePage === "traffic-page" && row && states[row.key]?.SessionID === session && states[row.key]?.Phase === "ready";
  const columns = () => field("view").value === "flows";
  function message(text) { setText(field("action"), text); }
  function button(label, fn) {
    const b = document.createElement("button");
    b.type = "button"; setText(b,label); b.onclick = fn; return b;
  }
  function refreshSoon(delay=0) {
    clearTimeout(timer);
    const ticket=++revision;
    timer=setTimeout(()=>refresh(ticket),delay);
  }
  function reset() { offset=0; refreshSoon(); }
  function showRows(page) {
    const flows=columns(), header=document.createElement("tr");
    const labels = ["域名 / IP", ...(flows?["虚拟机端点","对端","协议"]:["五元组数量"]), "上传量","下载量","总流量","首次出现","最近通信","操作"];
    for(const label of labels){ const h=document.createElement("th");setText(h,label);header.append(h); }
    field("head").replaceChildren(header);
    const fragment=document.createDocumentFragment();
    const when = n => new Date(n).toLocaleString(document.documentElement.lang,{hour12:false});
    for(const item of page.Rows||[]){
      const tr=document.createElement("tr");
      tr.dataset.hidden=String(item.Hidden);
      const values=[item.Target,...(flows?[item.Guest,item.Peer,item.Protocol]:[item.Count]),formatBytes(item.Up),formatBytes(item.Down),formatBytes(item.Up+item.Down),when(item.First),when(item.Last)];
      for(const value of values){const cell=tr.insertCell();cell.textContent=value;}
      const actions=tr.insertCell();
      if(!flows) actions.append(button("查看明细",()=>{target=item.Target;field("view").value="flows";reset();}));
      if(!item.Hidden) actions.append(button("隐藏",()=>action(async current=>{
        const old=current.prefs.TrafficHidden||"";
        const raw=await api.NormalizeTrafficHidden(old+"\n"+item.Target);
        await persistHidden(current,raw);message("已加入此虚拟机的隐藏名单。");
      })));
      else {const note=document.createElement("small");setText(note,"已隐藏");actions.append(note);}
      actions.append(button("加入阻断",()=>action(async (current,id)=>{
        current.saves=current.saves.catch(()=>{}).then(async ()=>{
          const lists=await api.RoutingLists(current.prefs.RouteRules||"");
          const rule = (item.Target.includes(":") ? "[" + item.Target + "]" : item.Target) + ":*";
          if(lists.Block.split(/\r?\n/).some(line=>line.split("#")[0].trim().toLowerCase()===rule.toLowerCase())) return;
          lists.Block=[lists.Block,rule].filter(Boolean).join("\n");
          const rules=await api.RoutingText(lists);
          await api.SaveRoutingRules(current.vm.Path,id,{...current.prefs,RouteRules:rules});
          current.prefs.RouteRules=rules;
        });
        await current.saves;message("已加入此虚拟机的阻断列表。");
      })));
      fragment.append(tr);
    }
    body.replaceChildren(fragment);
    offset=page.Offset;
    field("prev").disabled=offset===0;
    field("next").disabled=offset+(page.Rows?.length||0)>=page.Total;
    field("page-number").textContent=(page.Total?offset+1:0)+"–"+(offset+(page.Rows?.length||0))+" / "+page.Total;
    const lines=[];
    if(!page.Total)lines.push(i18n.translate("当前筛选下没有通信记录。"));
    if(page.HiddenFlows&&!field("hidden").checked)lines.push(i18n.translate("已隐藏五元组")+" "+page.HiddenFlows);
    if(page.OmittedBytes)lines.push(i18n.translate("五元组记录已满，未归集流量")+" "+formatBytes(page.OmittedBytes));
    if(page.NamesFull)lines.push(i18n.translate("域名记录已满，新增地址按 IP 显示。"));
    field("note").textContent=lines.join(" · ");
    field("unfilter").hidden=!target;
    field("vm").textContent=row.vm.Name+" · "+(target||displayPath(row.vm.Path));
  }
  async function refresh(ticket) {
    if(activePage!=="traffic-page" || !row || ticket!==revision)return;
    if(!active()){
      setText(field("note"),"代理会话已结束。");for(const b of body.querySelectorAll("button"))b.disabled=true;
      return;
    }
    try{
      const page=await api.TrafficAnalysis(row.vm.Path,session,{Flows:columns(),Offset:offset,Sort:field("sort").value,Asc:field("order").value==="asc",Search:field("search").value,ShowHidden:field("hidden").checked,Hidden:row.prefs.TrafficHidden||"",Target:target});
      if(ticket===revision && active())showRows(page);
    }catch(e){if(ticket===revision)setText(field("note"),String(e));}
    finally{if(ticket===revision && activePage==="traffic-page")timer=setTimeout(()=>refresh(ticket),4000);}
  }
  async function persistHidden(current,raw) {
    const old=current.prefs.TrafficHidden;
    current.prefs.TrafficHidden=raw;
    try{await save(current);}catch(e){if(current.prefs.TrafficHidden===raw)current.prefs.TrafficHidden=old;throw e;}
  }
  async function action(fn) {
    if(busy || !active())return;
    busy=true;message("");
    try{await fn(row,session);}
    catch(e){message(String(e));}
    finally{busy=false;refreshSoon();}
  }
  openTrafficAnalysis=key=>{
    if(busy||!machines.get(key)?.loaded||states[key]?.Phase!=="ready")return;
    row=machines.get(key);session=states[key].SessionID;
    showPage("traffic-page");field("vm").textContent=row.vm.Name+" · "+displayPath(row.vm.Path);
    field("view").value="targets";field("sort").value="total";field("order").value="desc";field("hidden").checked=false;
    field("search").value="";target="";body.replaceChildren();message("");setText(field("note"),"正在读取统计…");reset();
  };
  field("back").onclick=()=>{clearTimeout(timer);revision++;showPage("vm-page");choose(row.key);};
  for(const key of ["sort","order","hidden"])field(key).onchange=reset;
  field("view").onchange=()=>{target="";reset();};
  field("unfilter").onclick=()=>{target="";reset();};
  field("search").oninput=()=>{offset=0;refreshSoon(200);};
  field("prev").onclick=()=>{offset=Math.max(0,offset-40);refreshSoon();};
  field("next").onclick=()=>{offset+=40;refreshSoon();};
  field("refresh").onclick=()=>refreshSoon();
  let listRow;
  function openList(current){
    if(!current?.loaded)return;
    listRow=current;editor.value=current.prefs.TrafficHidden||"";setText(field("list-note"),"");list.showModal();
  }
  field("trust").onclick=()=>openList(row);
  el("edit-traffic-hidden").onclick=e=>{e.preventDefault();openList(machines.get(selected));};
  let listBusy=false;
  async function listAction(fn){
    if(listBusy)return;listBusy=true;
    for(const b of list.querySelectorAll("button"))b.disabled=true;
    editor.readOnly=true;
    try{await fn();}catch(e){setText(field("list-note"),String(e));}
    finally{listBusy=false;editor.readOnly=false;for(const b of list.querySelectorAll("button"))b.disabled=false;}
  }
  list.oncancel=e=>{if(listBusy)e.preventDefault();};
  field("list-close").onclick=()=>list.close();
  field("list-save").onclick=()=>listAction(async()=>{await persistHidden(listRow,await api.NormalizeTrafficHidden(editor.value));list.close();if(activePage==="traffic-page")reset();});
  field("export").onclick=()=>listAction(async()=>{if(await api.ExportTrafficHidden(editor.value))setText(field("list-note"),"名单已导出。");});
  field("import").onclick=()=>listAction(async()=>{const raw=await api.ImportTrafficHidden();if(raw!=null){editor.value=raw;setText(field("list-note"),"已导入，保存后生效。");}});
}
