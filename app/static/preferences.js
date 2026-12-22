(() => {
  const select = s => document.querySelector(s);
  const key = "edama.display.v1";
  const dialog = document.createElement("dialog");
  dialog.id = "appearance";
  dialog.setAttribute("aria-labelledby", "display-title");
  dialog.innerHTML = `
    <form method="dialog">
      <button class="close-display" aria-label="Close" value="close">×</button>
      <h2 id="display-title"></h2>
      <label for="appearance-mode"></label>
      <select id="appearance-mode"><option value="dark"></option><option value="light"></option><option value="system"></option></select>
      <label for="appearance-lang"></label>
      <select id="appearance-lang"><option value="en">English</option><option value="es">Español</option></select>
      <fieldset><legend></legend>
        <label><input type="checkbox" value="metrics"><span></span></label>
        <label><input type="checkbox" value="queue"><span></span></label>
        <label><input type="checkbox" value="graphs"><span></span></label>
      </fieldset>
      <p role="status"></p>
      <div class="display-actions"><button type="button" id="reset-display"></button><button class="btn btn-primary" id="save-display"></button></div>
    </form>`;
  document.body.append(dialog);
  const mode = select("#appearance-mode"), language = select("#appearance-lang");
  const panels = [...document.querySelectorAll("#view-dashboard > [data-panel]")];
  const container = select("#view-dashboard");
  const anchor = document.createComment("Dashboard layout");
  panels.at(-1).after(anchor);
  const panelList = dialog.querySelector("fieldset");
  const original = panels.map(p => p.dataset.panel);
  for (const panel of panels.slice(3)) {
    const label = document.createElement("label");
    const box = document.createElement("input");
    box.type="checkbox";
    box.value=panel.dataset.panel;
    label.append(box, document.createElement("span"));
    panelList.append(label);
  }
  for (const label of panelList.querySelectorAll("label")) {
    const row=document.createElement("div");
    row.className="layout-row";
    label.before(row);
    row.append(label);
    for (const [dir,symbol] of [[-1,"↑"],[1,"↓"]]) {
      const button=document.createElement("button");
      button.type="button";
      button.textContent=symbol;
      button.dataset.move=dir;
      button.onclick=()=>{
        const adjacent=dir===1 ? row.nextElementSibling : row.previousElementSibling;
        if (!adjacent?.matches(".layout-row")) return;
        if(dir===1) adjacent.after(row); else adjacent.before(row);
        display(read());
        button.focus();
      };
      row.append(button);
    }
  }
  const boxes = [...dialog.querySelectorAll("input")];
  const media = matchMedia("(prefers-color-scheme: light)");
  const defaults = {mode:"dark", lang:"en", hidden:[]};
  let saved;
  try { saved = JSON.parse(localStorage.getItem(key)); } catch {}
  if (!saved || !Array.isArray(saved.hidden) || !["dark","light","system"].includes(saved.mode)
      || !["en","es"].includes(saved.lang)) saved = defaults;
  const translations = [
    [".preferences-open, #display-title","Preferences","Preferencias"],
    ["#appearance label[for=appearance-mode]","Theme","Tema"],
    ["#appearance label[for=appearance-lang]","Sign-in and preferences language","Idioma de inicio de sesión y preferencias"],
    ["#appearance-mode option[value=dark]","Dark","Oscuro"],
    ["#appearance-mode option[value=light]","Light","Claro"],
    ["#appearance-mode option[value=system]","System","Sistema"],
    ["#appearance legend","Dashboard sections","Secciones del panel"],
    ["#appearance [value=metrics] + span","Overview","Resumen"],
    ["#appearance [value=queue] + span","Priority findings","Hallazgos prioritarios"],
    ["#appearance [value=graphs] + span","Charts","Gráficos"],
    ["#appearance [value=documents] + span","Report center","Informes"],
    ["#appearance [value=history] + span","Recent activity","Actividad reciente"],
    ["#recovery-hint","You can also use a one-time recovery code.","También puedes usar un código de recuperación."],
    ["#reset-display","Reset","Restablecer"],["#save-display","Save","Guardar"],
    ["label[for=login-otp]","Authenticator or recovery code (optional)","Código de autenticación (si está activado)"],
    ["#login-form h2","Welcome back","Te damos la bienvenida"],
    ["#login-form .card-desc","Sign in with your workspace account.","Usa tu cuenta del espacio de trabajo."],
    ["#login-form label[for=login-username]","Username or email *","Usuario o correo electrónico *"],
    ["#login-form label[for=login-password]","Password *","Contraseña *"],
    ["#login-form button[type=submit], [data-auth-mode=login]","Sign in","Iniciar sesión"],
    ["[data-auth-mode=register]","Join team","Unirse al equipo"],
    [".auth-lead","Your team's self-hosted security workspace.","El espacio de seguridad alojado por tu equipo."],
    [".brand-note","Free to self-host","Sin cuota de licencia"]
  ];
  function display(settings) {
    const es = settings.lang === "es";
    document.documentElement.dataset.theme = settings.mode === "system" ? (media.matches ? "light" : "dark") : settings.mode;
    translations.forEach(([selector,en,spanish]) => document.querySelectorAll(selector).forEach(el => {
      el.textContent = es ? spanish : en;
      el.lang = settings.lang;
    }));
    dialog.lang = settings.lang;
    for (const label of panelList.querySelectorAll(".layout-row")) {
      const title = label.querySelector("span").textContent;
      label.querySelectorAll("button").forEach(b=>b.setAttribute("aria-label",
        (b.dataset.move==="1" ? (es?"Bajar ":"Move down ") : (es?"Subir ":"Move up "))+title));
    }
    const order=Array.isArray(settings.order)?settings.order:original;
    for (const key of new Set([...order,...original])) {
      const panel=panels.find(p=>p.dataset.panel===key);
      if (panel) container.insertBefore(panel,anchor);
    }
    document.dispatchEvent(new CustomEvent("edama:language",{detail:settings.lang}));
    select(".close-display").setAttribute("aria-label",es ? "Cerrar" : "Close");
    select("#login-username").placeholder = es ? "Usuario o correo" : "Username or email";
    select("#login-password").placeholder = es ? "Contraseña" : "Password";
    document.querySelectorAll("#view-dashboard [data-panel]").forEach(el =>
      el.classList.toggle("panel-suppressed",settings.hidden.includes(el.dataset.panel)));
  }
  function fill(settings) {
    for (const key of new Set([...(Array.isArray(settings.order)?settings.order:original),...original])) {
      const box=boxes.find(b=>b.value===key);
      if (box) panelList.append(box.closest(".layout-row"));
    }
    mode.value = settings.mode;
    language.value = settings.lang;
    boxes.forEach(el => el.checked = !settings.hidden.includes(el.value));
    display(settings);
  }
  const read = () => ({order:[...panelList.querySelectorAll("input")].map(b=>b.value),mode:mode.value,lang:language.value,hidden:boxes.filter(el=>!el.checked).map(el=>el.value)});
  fill(saved);
  document.querySelectorAll(".preferences-open").forEach(button => button.onclick = () => {
    fill(saved);
    dialog.querySelector("p").textContent = saved.lang==="es" ? "Solo en este navegador." : "Applies to this browser only.";
    dialog.showModal();
  });
  dialog.onchange = () => {
    display(read());
    dialog.querySelector("p").textContent = language.value==="es" ? "Solo en este navegador." : "Applies to this browser only.";
  };
  select("#reset-display").onclick = () => { fill(defaults); dialog.querySelector("p").textContent = "Save to restore defaults."; };
  dialog.onclose = () => fill(saved);
  dialog.querySelector("form").onsubmit = event => {
    if (event.submitter?.id !== "save-display") return;
    saved = read();
    try { localStorage.setItem(key,JSON.stringify(saved)); }
    catch {
      event.preventDefault();
      dialog.querySelector("p").textContent = saved.lang==="es" ? "Solo para esta sesión." : "Storage unavailable. Applied for this session.";
    }
  };
  media.addEventListener("change", () => display(dialog.open ? read() : saved));
})();
