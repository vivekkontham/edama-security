(() => {
  const $ = id => document.getElementById(id);
  const dialog=$("release-dialog"), body=$("release-body"), status=$("release-state");
  const el=(tag,text,cls)=>{
    const node=document.createElement(tag);
    if(text!=null) node.textContent=text;
    if(cls) node.className=cls;
    return node;
  };
  let admin=false, selected="", version=0;
  const busy=value=>{
    $("release-close").disabled=value;
    for(const btn of body.querySelectorAll("button")) btn.disabled=value;
  };
  const message=text=>{status.textContent=text;};
  function open(title){
    ++version;
    body.replaceChildren();
    $("release-title").textContent=title;
    busy(false);
    message("");
    if(!dialog.open)dialog.showModal();
    return version;
  }
  function action(text,handler,primary=false){
    const btn=el("button",text,primary?"btn btn-primary":"btn");
    btn.type="button";
    btn.onclick=handler;
    return btn;
  }
  async function api(path,opts={}){
    const res=await fetch(path,{cache:"no-store",...opts});
    const data=await res.json();
    if(!res.ok)throw Error(typeof data.detail==="string"?data.detail:"Request failed. Check your inputs.");
    return data;
  }
  function credentials(kind,scan,approval){
    const creating=kind==="create";
    const form=el("form");
    const secret=(text,minimum,auto)=>{
      const label=el("label",text);
      const input=el("input");
      input.type="password";
      input.required=true;
      input.minLength=minimum;
      input.maxLength=minimum===16?256:128;
      input.autocomplete=auto;
      label.append(input);
      form.append(label);
      return input;
    };
    const password=secret("Administrator password",1,"current-password");
    const passphrase=secret("Signing passphrase · 16 or more characters",16,creating?"new-password":"off");
    const repeat=creating?secret("Confirm signing passphrase",16,"new-password"):null;
    const submit=el("button",creating?"Generate key pair":"Sign and verify digest","btn btn-primary");
    submit.type="submit";
    form.append(submit);
    form.onsubmit=async e=>{
      e.preventDefault();
      if(submit.disabled)return;
      if(repeat && repeat.value!==passphrase.value){message("The passphrases differ.");return;}
      const request={password:password.value,passphrase:passphrase.value};
      if(!creating)request.approval=approval;
      const id=version;
      form.reset();
      busy(true);
      message(creating?"Generating keys…":"Publishing the signature and checking the registry…");
      try{
        await api(creating?"/releases/key":"/releases/"+encodeURIComponent(scan)+"/sign",
          {method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(request)});
        if(id!==version)return;
        if(creating)await keys();else await signing(scan);
      }catch(err){if(id===version)message(err.message);}
      finally{if(id===version)busy(false);}
    };
    body.append(form);
  }
  async function keys(){
    const id=open("Signing keys");
    try{
      const key=await api("/releases/key");
      if(id!==version)return;
      if(!key.configured){
        body.append(el("h3","Create a workspace key"),el("p","Cosign stores the encrypted private key in the signing volume. Save a separate passphrase in your password manager. Edama cannot recover it."));
        if(admin)credentials("create");else message("An administrator must create the key.");
        return;
      }
      body.append(el("span","Public key available","trust-label"),el("p","SHA-256 fingerprint of the public PEM file"),el("code",key.fingerprint));
      const links=el("div",null,"trust-links");
      for(const [label,path] of [["Download public key","public"],["Kubernetes policy","policy"]]){
        const link=el("a",label,"btn");
        link.href="/releases/key/"+path;
        link.download="";
        links.append(link);
      }
      body.append(links,el("p","Requires Sigstore policy-controller. The policy checks every image in opted-in namespaces at admission, including third-party images. Review it in a test namespace first."));
      if(selected)body.append(action("View selected image",()=>signing(selected)));
    }catch(err){if(id===version)message(err.message);}
  }
  async function signing(scan){
    const id=open("Image signing");
    if(!scan){message("Select a risk assessment first.");return;}
    try{
      const data=await api("/releases/"+encodeURIComponent(scan)+"/status");
      if(id!==version)return;
      body.append(el("p","Risk assessment · "+scan));
      if(data.image)body.append(el("code",data.image));
      if(data.receipt){
        body.append(el("span","Verified at publication","trust-label"),el("p","Signed by "+data.receipt.signer+" · "+new Date(data.receipt.signed_at).toLocaleString()),
          el("p","Public key fingerprint"),el("code",data.receipt.key_id),action("Verification downloads",keys));
      }else if(data.reason){
        body.append(el("h3","Signing unavailable"),el("p",data.reason),action("Manage keys",keys));
      }else if(admin){
        body.append(el("span","Risk accepted","trust-label"),el("p","Confirm this immutable digest. Signing publishes a signature to the registry. Rejecting the risk later will not remove that signature."));
        credentials("sign",scan,data.approval);
      }else message("An administrator can sign this accepted image.");
    }catch(err){if(id===version)message(err.message);}
  }
  async function cloud(){
    const id=open("Cloud reports");
    const input=el("input");
    input.type="file";input.accept=".json,.sarif,application/json";
    const label=el("label","SARIF 2.1.0 or AWS ASFF · up to 5 MiB");
    label.append(input);
    const history=el("div");
    function show(rows){
      history.replaceChildren(el("h3","Your recent imports"));
      if(!rows.length)history.append(el("p","No reports imported."));
      for(const row of rows){
        const group=el("section",null,"trust-results");
        group.append(el("strong",row.format+" · "+row.total+" records"),el("time",new Date(row.created_at).toLocaleString()));
        for(const [name,counts] of [["Severity",row.levels],["Control results",row.compliance]]){
          group.append(el("p",name));
          const line=el("div",null,"trust-links");
          for(const [key,n] of Object.entries(counts))line.append(el("span",key.replaceAll("_"," ")+" "+n,"trust-label"));
          group.append(line);
        }
        history.append(group);
      }
    }
    const upload=action("Import summary",async()=>{
      const file=input.files[0];
      if(!file || file.size>5242880){message("Choose a report up to 5 MiB.");return;}
      busy(true);message("Reading report…");
      try{
        await api("/cloud-reviews",{method:"POST",headers:{"Content-Type":"application/json"},body:file});
        const data=await api("/cloud-reviews");
        if(id===version){show(data);input.value="";message("Summary saved.");}
      }catch(err){if(id===version)message(err.message);}
      finally{if(id===version)busy(false);}
    },true);
    body.append(el("p","Only aggregate counts are saved. Remove secrets before upload. Imported reports cannot authorize image signing."),label,upload,
      el("p","SARIF error, warning and note map to high, medium and low. ASFF uses the reported severity label."),history);
    try{const rows=await api("/cloud-reviews");if(id===version)show(rows);}
    catch(err){if(id===version)message(err.message);}
  }
  document.addEventListener("edama:user",e=>{
    admin=e.detail.role==="admin";
    $("cloud-open").hidden=!admin && e.detail.role!=="security_engineer";
    $("trust-actions").hidden=false;
  });
  document.addEventListener("edama:logout",()=>{
    admin=false;selected="";version++;
    dialog.close();body.replaceChildren();$("trust-actions").hidden=true;
  });
  document.addEventListener("edama:dossier",e=>{selected=e.detail;});
  document.addEventListener("edama:accepted",e=>signing(e.detail));
  $("sign-open").onclick=()=>signing($("risk-scan-select").value || selected);
  $("keys-open").onclick=keys;
  $("cloud-open").onclick=cloud;
  $("release-close").onclick=()=>dialog.close();
  dialog.oncancel=e=>{if($("release-close").disabled)e.preventDefault();};
  dialog.onclose=()=>{version++;body.replaceChildren();message("");};
})();
