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
  const activity = select("#activity-dialog");
  const lastEvents = activity.querySelector("ol");
  const status = activity.querySelector("p");
  let pending;
  activity.onclose = () => {
    pending?.abort();
    lastEvents.replaceChildren();
    status.textContent = "";
  };
  select("#account-events").onclick = async () => {
    const controller = new AbortController();
    pending = controller;
    activity.showModal();
    status.textContent = "Loading recent activity…";
    try {
      const response = await fetch("/auth/me/activity", {signal:controller.signal, cache:"no-store"});
      if (!response.ok) throw Error();
      const data = await response.json();
      if (controller.signal.aborted) return;
      status.textContent = data.enrolled ? "Authenticator enabled" : "Authenticator off. Contact your administrator to enroll.";
      const names = {signed_in:"Signed in", account_changed:"Account settings changed", created:"Account created", mfa_enrolled:"Authenticator enabled"};
      for (const event of data.events) {
        const li = document.createElement("li");
        const date = new Date(event.recorded.replace(" ","T")+"Z");
        li.textContent = (names[event.action] || "Account event") + " · " + date.toLocaleString();
        lastEvents.append(li);
      }
      if (!data.events.length) lastEvents.textContent = "No recent activity.";
    } catch {
      if (!controller.signal.aborted) status.textContent = "Activity unavailable. Try signing in again.";
    }
  };
  const mode = select("#appearance-mode"), language = select("#appearance-lang");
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
    ["#reset-display","Reset","Restablecer"],["#save-display","Save","Guardar"],
    ["label[for=login-otp]","Authenticator code (if enrolled)","Código de autenticación (si está activado)"],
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
    select(".close-display").setAttribute("aria-label",es ? "Cerrar" : "Close");
    select("#login-username").placeholder = es ? "Usuario o correo" : "Username or email";
    select("#login-password").placeholder = es ? "Contraseña" : "Password";
    document.querySelectorAll("#view-dashboard [data-panel]").forEach(el =>
      el.classList.toggle("panel-suppressed",settings.hidden.includes(el.dataset.panel)));
  }
  function fill(settings) {
    mode.value = settings.mode;
    language.value = settings.lang;
    boxes.forEach(el => el.checked = !settings.hidden.includes(el.value));
    display(settings);
  }
  const read = () => ({mode:mode.value,lang:language.value,hidden:boxes.filter(el=>!el.checked).map(el=>el.value)});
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
