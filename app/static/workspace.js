(() => {
  const $ = s => document.querySelector(s);
  const trigger = $("#workspace-button");
  const dialog = $("#activity-dialog");
  const make = (tag, text, klass) => {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (klass) el.className = klass;
    return el;
  };
  const button = (label, handler) => {
    const b = make("button",label,"btn");
    b.type="button";
    b.onclick=handler;
    return b;
  };
  let es = $("#appearance-lang").value==="es";
  const t = (en,sp) => es?sp:en;
  let role, inbox, abort, providers=[];
  const names = {
    directory_update:["Directory update","Cambio de directorio"],
    created:["Account created","Cuenta creada"], signed_in:["Signed in","Inicio de sesión"],
    account_changed:["Settings changed","Configuración modificada"],
    mfa_enrolled:["Authenticator enabled","Autenticador activado"],
    recovery_used:["Recovery code used","Código de recuperación utilizado"]
  };
  const navigation = {
    dashboard:"Panel",projects:"Proyectos",vulnerabilities:"Vulnerabilidades",risks:"Registro de riesgos",
    "threat-intel":"Inteligencia de amenazas",reports:"Gráficos e informes",launch:"Nuevo análisis",
    schedules:"Programación",logs:"Registros y auditoría",access:"Equipo y configuración"
  };
  function localize() {
    const unread = inbox?.events.filter(e=>e.id>inbox.read).length || 0;
    trigger.textContent=t("Account center","Centro de cuenta") + (unread?"  ·  "+unread:"");
    trigger.lang=es?"es":"en";
    for(const [tab,label] of Object.entries(navigation)){
      const el=document.querySelector('.nav-item[data-tab="'+tab+'"] span:nth-child(2)');
      if(el){
        el.dataset.original ||= el.textContent;
        el.textContent=es?label:el.dataset.original;
        el.lang=trigger.lang;
      }
    }
    const links=$("#federation-links");
    links.replaceChildren();
    for (const p of providers) {
      const link=make("a",t("Continue with ","Continuar con ")+p.label,"btn");
      link.href="/auth/federation/"+encodeURIComponent(p.id);
      links.append(link);
    }
  }
  localize();
  fetch("/auth/providers",{cache:"no-store"}).then(r=>r.ok?r.json():[]).then(p=>{providers=p;localize();}).catch(()=>{});
  document.addEventListener("edama:language", e=>{es=e.detail==="es";localize();});
  document.addEventListener("edama:logout",()=>{
    abort?.abort();
    dialog.close();
    dialog.replaceChildren();
    inbox=null;
    role=null;
    localize();
  });
  document.addEventListener("edama:user",e=>{
    role=e.detail.role;
    refresh().catch(()=>{});
  });
  async function call(url,signal,body) {
    const options={cache:"no-store",signal};
    if(body!==undefined) Object.assign(options,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)});
    const result=await fetch(url,options);
    if(!result.ok) throw Error(t("Request failed. Check your credentials and try again.","Comprueba tus datos e inténtalo de nuevo."));
    return result.status===204?null:result.json();
  }
  async function refresh(){
    abort?.abort();
    abort=new AbortController();
    const signal=abort.signal;
    const data=await call("/auth/me/inbox",signal);
    if(!signal.aborted){inbox=data;localize();}
  }
  dialog.onclose=()=>{abort?.abort();dialog.replaceChildren();};
  trigger.onclick=async()=>{
    dialog.lang=trigger.lang;
    const header=make("header");
    const title=make("h2",t("Account center","Centro de cuenta"));
    title.id="events-heading";
    header.append(title,button(t("Close","Cerrar"),()=>dialog.close()));
    const page=make("section");
    const bar=make("div",undefined,"account-bar");
    const status=make("p",t("Loading…","Cargando…"),"account-status");
    status.setAttribute("role","status");
    dialog.replaceChildren(header,bar,status,page);
    dialog.showModal();
    try{await refresh();}catch{status.textContent=t("Activity unavailable. Reopen to retry.","Actividad no disponible. Inténtalo de nuevo.");return;}
    if(!dialog.open || !inbox) return;
    const signal=abort.signal;
    const choices=[
      [t("Notifications","Notificaciones"),notifications],
      [t("Sign-in security","Seguridad"),security]
    ];
    if(role==="admin") choices.push([t("Services","Servicios"),services]);
    for(const [label,draw] of choices){
      const tab=button(label,()=>{
        for(const b of bar.children)b.setAttribute("aria-pressed",String(b===tab));
        status.textContent="";
        page.replaceChildren();
        draw();
      });
      bar.append(tab);
    }
    bar.firstChild.click();

    function notifications(){
      const unread=inbox.events.filter(e=>e.id>inbox.read).length;
      const top=make("div",undefined,"account-row");
      top.append(make("strong",unread+t(" unread"," sin leer")));
      const mark=button(t("Mark all read","Marcar como leídas"),async()=>{
        mark.disabled=true;
        try{
          const last=inbox.events[0].id;
          await call("/auth/me/inbox/"+last,signal,{});
          if(signal.aborted)return;
          inbox.read=last;
          localize();
          if(page.contains(mark)){page.replaceChildren();notifications();}
        }catch{mark.disabled=false;status.textContent=t("Please retry.","Inténtalo otra vez.");}
      });
      mark.disabled=!unread;
      top.append(mark);
      page.append(top);
      const list=make("ol");
      for(const event of inbox.events){
        const li=make("li");
        const date=new Date(event.recorded.replace(" ","T")+"Z");
        const label=names[event.action] || ["Account update","Actualización de cuenta"];
        li.append(make("span",label[es?1:0]),make("time",date.toLocaleString(es?"es":"en",{dateStyle:"medium",timeStyle:"short"})));
        if(event.id>inbox.read){
          li.className="unread";
          li.prepend(make("small",t("New","Nueva")));
        }
        list.append(li);
      }
      page.append(list);
    }
    function security(){
      page.append(make("h3",t("Two-step verification","Verificación en dos pasos")));
      if(inbox.directory){page.append(make("p",t("Managed by your identity provider.","Gestionada por tu proveedor de identidad.")));return;}
      if(inbox.enrolled){page.append(make("p",t("Authenticator enabled. Keep your recovery codes private.","Autenticador activado. Guarda tus códigos en privado.")));return;}
      const form=make("form");
      const label=make("label",t("Current password","Contraseña actual"));
      const password=make("input");
      password.type="password";password.autocomplete="current-password";password.required=true;
      label.append(password);
      const submit=make("button",t("Set up authenticator","Configurar autenticador"),"btn btn-primary");
      const fields=make("div");
      form.append(label,fields,submit);
      page.append(form);
      let code;
      form.onsubmit=async e=>{
        e.preventDefault();
        if(submit.disabled)return;
        status.textContent="";
        submit.disabled=true;
        for(const tab of bar.children)tab.disabled=true;
        try{
          const body={password:password.value};
          if(code)body.code=code.value;
          const data=await call("/auth/me/enrollment"+(code?"/confirm":""),signal,body);
          if(signal.aborted || !form.isConnected)return;
          if(!code){
            const hint=make("p",t("Enter this private key in your authenticator within five minutes.","Introduce esta clave privada en tu autenticador antes de cinco minutos."));
            const proof=make("label",t("Six-digit code","Código de seis dígitos"));
            code=make("input");code.pattern="[0-9]{6}";code.autocomplete="one-time-code";code.required=true;code.inputMode="numeric";
            proof.append(code);
            fields.append(hint,make("code",data.key),proof);
            submit.textContent=t("Verify and enable","Verificar y activar");
            code.focus();
          }else{
            password.value="";
            const out=make("pre",data.codes.join("\n"));
            const done=button(t("Back to sign in","Volver a iniciar sesión"),()=>location.replace("/"));
            page.replaceChildren(make("h3",t("Save your recovery codes","Guarda los códigos de recuperación")),
                make("p",t("Shown once. Each code works once with your password. Sign in again with the next code.","Cada código funciona una vez con tu contraseña. Vuelve a iniciar sesión.")),out,done);
            header.lastChild.onclick=done.onclick;
            dialog.addEventListener("close",()=>location.replace("/"),{once:true});
            bar.replaceChildren();
            done.focus();
          }
        }catch(err){status.textContent=err.message;}
        finally{submit.disabled=false;for(const tab of bar.children)tab.disabled=false;}
      };
    }
    async function services(){
      const grid=make("dl");
      page.append(grid);
      try{
        const data=await call("/settings/community",signal);
        const off=t("Not configured","Sin configurar");
        for(const [title,value] of [
          [t("Workspace","Espacio"),data.workspace],[t("Storage","Base de datos"),data.database],
          [t("Single sign-on","Inicio de sesión único"),data.providers.join(", ")||off],
          ["SCIM",data.scim?t("Configured","Configurado"):off],
          [t("Connectors","Conectores"),data.connectors.join(", ")||off],
          [t("License","Licencia"),"Apache-2.0"]]){
          grid.append(make("dt",title),make("dd",value));
        }
        if(page.contains(grid))page.append(make("p",t("Configuration only. Connection health is not tested here.","Solo configuración. No se verifica la conexión.")));
      }catch{if(page.contains(grid))status.textContent=t("Settings unavailable.","Configuración no disponible.");}
    }
  };
})();
