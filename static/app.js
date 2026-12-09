const $ = id => document.getElementById(id);
const savedTheme=localStorage.getItem('apk-lens-theme');
if(savedTheme==='dark')document.body.classList.add('dark-theme');
let selected = null, report = null, busy = false, downloadUrl = null, executionKey = null;
let activeProject=null, projectJobs=[], projects=[], currentJobId=null, viewVersion=0, pollTimer=null, historyTimer=null, displayName="Исследователь", dialogMode="create", contextProject=null;
const confidence = {high:'Высокая',medium:'Средняя',low:'Низкая',unknown:'Не определена'};
const routeStatus = {candidate:'Предложен',needs_validation:'Проверить формат',needs_inspection:'Нужен анализ',missing_inputs:'Не хватает файлов'};
const routeNames = {android_dex:'Android DEX',hermes_bytecode:'Hermes',managed_assembly:'.NET-сборка',javascript_text:'JavaScript',native_elf:'Нативные библиотеки',dart_aot:'Dart AOT',dart_payload:'Dart payload',unity_il2cpp:'Unity IL2CPP',dotnet_assembly_store:'.NET assembly store',android_resources:'Android-ресурсы'};
function el(tag, text, cls) { const n=document.createElement(tag); if(text!==undefined)n.textContent=text; if(cls)n.className=cls; return n; }
function applyTheme(dark){
  document.body.classList.toggle('dark-theme',dark);
  localStorage.setItem('apk-lens-theme',dark?'dark':'light');
  const button=$('theme-toggle');
  if(button){button.setAttribute('aria-pressed',String(dark));$('theme-label').textContent=dark?'Светлая тема':'Тёмная тема';button.querySelector('.theme-toggle-icon').textContent=dark?'☀':'☾';}
}
function error(message) { $('error').textContent=message; $('error').hidden=!message; }
function phase(index, text) {
  document.querySelectorAll('#steps li').forEach((n,i)=>{ n.className=i<index?'done':i===index?'current':''; n.querySelector('.step-check').textContent=i<index?'✓':''; });
  $('status').textContent=text;
  $('state-badge').textContent=index===0?'ЗАГРУЗКА':index===1?'АНАЛИЗ':index===2?'ДЕКОМПИЛЯЦИЯ':index===3?'ГОТОВО':'ОЖИДАНИЕ';
}
function clearReport() { report=null; executionKey=null; downloadUrl=null; SecurityResults.reset(); $('download-code').disabled=true; $('execution').hidden=true; $('report').hidden=true; $('empty').hidden=false;  $('result-meta').textContent='Пока нет данных'; }
function choose(file) {
  if(busy)return;
  clearReport(); error(''); selected=null;
  $('file-title').textContent='Перетащите APK или XAPK сюда'; $('file-description').textContent='или нажмите, чтобы выбрать файл';
  $('analyze').disabled=true; phase(-1,'Выберите APK или XAPK, чтобы начать анализ.');
  if(!file)return;
  if(!/\.(apk|xapk)$/i.test(file.name)){error('Выберите файл с расширением .apk или .xapk.');return;}
  if(file.size>1024*1024*1024){error('Файл слишком большой. Лимит — 1 GiB.');return;}
  if(!file.size){error('Файл пустой. Выберите другой APK или XAPK.');return;}
  selected=file; $('file-title').textContent=file.name;
  $('file-description').textContent=`${(file.size/1024/1024).toFixed(2)} MiB · готов к анализу`;
  $('analyze').disabled=false; $('status').textContent='Файл выбран. Нажмите «Анализировать».';
}
function chooseFolder(inputFiles){
  if(busy)return;
  choose(null);
  const all=[...inputFiles], files=all.filter(f=>/\.(apk|xapk)$/i.test(f.name));
  if(all.reduce((sum,f)=>sum+f.size,0)>5*1024**3){error('Размер папки превышает лимит 5 GiB.');return;}
  if(!files.length){error('В выбранной папке нет APK/XAPK-файлов.');return;}
  if(files.length>1000){error('В одной загрузке допускается до 1000 APK/XAPK.');return;}
  const invalid=files.find(f=>!f.size||f.size>1024**3);
  if(invalid){error(!invalid.size?`Пустой файл: ${invalid.name}`:`Файл превышает лимит 1 GiB: ${invalid.name}`);return;}
  selected=files;
  const size=files.reduce((sum,f)=>sum+f.size,0), skipped=all.length-files.length;
  $('file-title').textContent=`Выбрано ${files.length} APK/XAPK`;
  $('file-description').textContent=`${(size/1024**2).toFixed(2)} MiB · отдельный анализ для каждого APK${skipped?` · Пропущено других файлов: ${skipped}`:''}`;
  $('analyze').disabled=false;phase(-1,'Папка выбрана. Нажмите «Анализировать».');
}
function evidence(card, data) {
  const d=el('details'); d.append(el('summary','Показать признаки / файлы'));
  d.append(el('pre',typeof data==='string'?data:JSON.stringify(data,null,2))); card.append(d);
}
function card(title,badge,level) {
  const n=el('article',undefined,'card'), head=el('div',undefined,'card-head');
  head.append(el('h3',title));
  if(badge)head.append(el('span',badge,`badge ${level||''}`));
  n.append(head); return n;
}
function render(data) {
  report=data; $('empty').hidden=true; $('report').hidden=false; 
  $('result-meta').textContent=`${data.upload.filename} · ${data.upload.analysis_seconds.toFixed(2)} с`;
  const container=data.container;
  $('container-info').hidden=!container;
  $('container-info').textContent=container?`Из XAPK ${container.filename}: ${container.member}. APK в контейнере: ${container.apk_count}; каждый анализируется отдельно и доступен в истории проекта. Пропущено других файлов (включая OBB): ${container.ignored_files}.`:'';
  $('stats').replaceChildren();
  [[data.frameworks.length+data.components.length,'Технологий и компонентов'],[new Set(data.languages.map(x=>x.name)).size,'Языковых гипотез'],[data.dex_files.length,'DEX-файлов'],[data.abis.join(', ')||'—','Архитектуры']].forEach(([value,label])=>{const n=el('div',undefined,'stat');n.append(el('strong',String(value)),el('span',label));$('stats').append(n);});
  for(const id of ['technologies','languages','plan','artifacts'])$(id).replaceChildren();
  [...data.frameworks,...data.components].forEach(x=>{const n=card(x.name,confidence[x.confidence],x.confidence);n.append(el('p',data.frameworks.includes(x)?'Признаки фреймворка в APK':'Компонент или технология внутри APK'));evidence(n,x.evidence);$('technologies').append(n);});
  if(!$('technologies').children.length)$('technologies').append(el('p','Известные фреймворки не найдены. Посмотрите языки и форматы кода: отсутствие совпадений не доказывает Java.','muted'));
  data.languages.forEach(x=>{const n=card(x.name,confidence[x.confidence],x.confidence);evidence(n,x.evidence);$('languages').append(n);});
  if(!data.languages.length)$('languages').append(el('p','Недостаточно признаков для определения языка.','muted'));
  data.decompilation_plan.forEach(x=>{const n=card(routeNames[x.kind]||x.kind);n.append(el('p',x.tools.join(' → ')));$('plan').append(n);});
  data.artifacts.forEach(x=>{const n=card(x.format,`${x.files.length} файл(ов)`);evidence(n,x.files);$('artifacts').append(n);});
  if(!data.artifacts.length)$('artifacts').append(el('p','Поддерживаемые форматы кода не найдены.','muted'));
}
function setBusy(value){busy=value;$('file').disabled=value;$('folder').disabled=value;$('choose-folder').disabled=value;$('reset').disabled=value;$('analyze').disabled=value||!selected;$('analyze').textContent=value?'Выполняется…':'Анализировать →';}
$('file').addEventListener('change',e=>choose(e.target.files[0]));
$('folder').addEventListener('change',e=>chooseFolder(e.target.files));
$('choose-folder').addEventListener('click',()=>{if(!busy){$('folder').value='';$('folder').click();}});
for(const name of ['dragenter','dragover'])$('dropzone').addEventListener(name,e=>{e.preventDefault();if(!busy)$('dropzone').classList.add('drag');});
for(const name of ['dragleave','drop'])$('dropzone').addEventListener(name,e=>{e.preventDefault();$('dropzone').classList.remove('drag');});
$('dropzone').addEventListener('drop',e=>{if(busy)return;if(e.dataTransfer.files.length>1)chooseFolder(e.dataTransfer.files);else choose(e.dataTransfer.files[0]);});
$('reset').addEventListener('click',()=>{if(activeProject)navigate('#project/'+activeProject.id+'/new');});
$('analyze').addEventListener('click',()=>{
  if(!selected||busy||!activeProject)return;
  const token=viewVersion, projectId=activeProject.id;
  clearReport();error('');setBusy(true);phase(0,'Загрузка APK/XAPK на сервер…');
  const batch=Array.isArray(selected), xhr=new XMLHttpRequest(),form=new FormData();
  if(batch)selected.forEach(file=>form.append('apks',file,file.webkitRelativePath||file.name));
  else form.append('apk',selected);
  form.append('project_id',projectId);
  xhr.open('POST',batch?'/api/jobs/batch':'/api/jobs');xhr.responseType='json';xhr.timeout=1800000;
  const visible=()=>token===viewVersion;
  xhr.upload.onprogress=e=>{if(visible()&&e.lengthComputable)$('status').textContent=`Загрузка APK/XAPK: ${Math.round(e.loaded/e.total*100)}%`;};
  xhr.upload.onload=()=>{if(visible())phase(1,'Загрузка завершена, создаётся задача…');};
  function fail(message){if(!visible()){workspaceError(message);return;}error(message);phase(-1,'Анализ не завершён. Можно повторить попытку.');$('state-badge').textContent='ОШИБКА';}
  let queued=false;
  xhr.onload=()=>{const id=batch?xhr.response?.jobs?.[0]?.id:xhr.response?.id;if(xhr.status===202&&id){queued=true;loadProjects();if(visible())navigate('#project/'+projectId+'/job/'+id);else if(activeProject?.id===projectId)refreshHistory(viewVersion);}else fail(xhr.response?.error||`Ошибка сервера (${xhr.status}). Повторите попытку.`);};
  xhr.onerror=()=>fail('Нет соединения с сервером. Проверьте, что приложение запущено.');
  xhr.ontimeout=()=>fail('Время загрузки истекло. Проверьте историю проекта перед повторной отправкой.');
  xhr.onloadend=()=>{if(!queued&&visible())setBusy(false);};xhr.send(form);
});
function activateTab(button){document.querySelectorAll('[data-tab]').forEach(b=>{const active=b===button;b.setAttribute('aria-selected',String(active));b.tabIndex=active?0:-1;$(b.dataset.tab).hidden=!active;});}
document.querySelectorAll('[data-tab]').forEach(button=>{button.addEventListener('click',()=>activateTab(button));button.addEventListener('keydown',e=>{const tabs=[...document.querySelectorAll('[data-tab]')];let index=tabs.indexOf(button);if(e.key==='ArrowRight')index=(index+1)%tabs.length;else if(e.key==='ArrowLeft')index=(index+tabs.length-1)%tabs.length;else return;e.preventDefault();activateTab(tabs[index]);tabs[index].focus();});});
activateTab($('tab-technologies'));
$('theme-toggle').addEventListener('click',()=>applyTheme(!document.body.classList.contains('dark-theme')));
applyTheme(document.body.classList.contains('dark-theme'));

const executionStatus={success:'Готово',extracted:'Извлечено',partial:'Частично',failed:'Ошибка',timeout:'Тайм-аут',unavailable:'Не установлен',unsupported:'Не поддерживается',no_output:'Нет кода',limit_exceeded:'Превышен лимит'};
function showExecution(job){
  $('execution').hidden=false;
  $('execution-summary').hidden=job.state!=='running';
  $('execution-summary').textContent=job.state==='running'?job.stage:'';
  const steps=job.steps||[];
  const active=job.state==='running'&&job.stage?.startsWith('Выполняется ')?job.stage.slice('Выполняется '.length):null;
  const key=JSON.stringify([steps,active]);
  if(executionKey===key)return;
  executionKey=key;
  const expanded=new Set([...$('execution-steps').querySelectorAll('details[open]')].map(n=>n.dataset.key));
  const scrollPositions=new Map([...$('execution-steps').querySelectorAll('.execution-group-body')].map(n=>[n.parentElement.dataset.key,n.scrollTop]));
  const groups=new Map();
  steps.forEach((step,index)=>{if(!groups.has(step.tool))groups.set(step.tool,[]);groups.get(step.tool).push({step,index});});
  if(active&&!groups.has(active))groups.set(active,[]);
  $('execution-steps').replaceChildren();
  for(const [tool,items] of groups){
    const group=el('details',undefined,'execution-group');group.dataset.key='tool:'+tool;group.open=expanded.has(group.dataset.key);
    const summary=el('summary',undefined,'execution-group-summary');
    summary.append(el('strong',tool));
    const statuses=new Set(items.map(({step})=>step.status));
    const successful=items.every(({step})=>['success','extracted'].includes(step.status));
    const groupStatus=statuses.size===1?(executionStatus[items[0].step.status]||items[0].step.status):successful?'Готово':'Частично';
    summary.append(el('span',active===tool?'В работе':groupStatus,'badge '+(active===tool?'running':successful?'medium':'low')));
    group.append(summary);
    const body=el('div',undefined,'execution-group-body');
    if(active===tool)body.append(el('p','Обработка файлов продолжается. Результаты появляются по мере готовности.','muted'));
    for(const {step,index} of items){
      const item=el('details',undefined,'execution-item');item.dataset.key='step:'+index;item.open=expanded.has(item.dataset.key);
      const line=el('summary');
      const files=step.inputs||[];
      const label=files.length?files.map(p=>p.split('/').pop()).join(', '):(step.output||'Результат');
      const filename=el('span',label,'execution-filename');filename.title=label;
      line.append(filename,el('span',executionStatus[step.status]||step.status,'execution-item-status'));
      item.append(line);
      const paths=[...new Set([...files,step.output,step.log].filter(Boolean))];
      if(paths.length)item.append(el('pre',paths.join('\n'),'execution-path'));
      body.append(item);
    }
    group.append(body);$('execution-steps').append(group);
    body.scrollTop=scrollPositions.get(group.dataset.key)||0;
  }
}

async function pollJob(id, token=viewVersion){
  if(token!==viewVersion)return;
  setBusy(true);
  let data;
  try{
    const response=await fetch('/api/jobs/'+encodeURIComponent(id));
    data=await response.json();
    if(token!==viewVersion)return;
    if(!response.ok){error(data.error||'Задача недоступна.');setBusy(false);return;}
  }catch(e){if(token!==viewVersion)return;$('status').textContent='Связь с сервером потеряна. Повторная проверка через 5 секунд…';pollTimer=setTimeout(()=>pollJob(id,token),5000);return;}
  if(!selected){$('file-title').textContent=data.filename;$('file-description').textContent='Текущая задача · файл уже загружен';}
  if(data.report&&JSON.stringify(data.report)!==JSON.stringify(report))render(data.report);
  if(data.report)SecurityResults.render(data.report.security,data.state,id);
  showExecution(data);
  if(data.state==='completed'||data.state==='partial'){
    downloadUrl=data.download_url;$('download-code').disabled=!downloadUrl;
    phase(3,data.state==='partial'?'Готов частичный результат. Подробности указаны для каждого инструмента.':'Обработка завершена. Архив с результатами готов.');
    if(data.state==='partial')$('state-badge').textContent='ЧАСТИЧНО';
    $('execution-summary').textContent='';
    setBusy(false);refreshHistory(token);loadProjects();return;
  }
  if(data.state==='failed'){error(data.error||'Ошибка обработки.');phase(-1,data.stage);$('state-badge').textContent='ОШИБКА';setBusy(false);refreshHistory(token);loadProjects();return;}
  phase(data.report?2:1,data.stage);
  if(data.stage?.startsWith('Безопасность:'))$('state-badge').textContent='БЕЗОПАСНОСТЬ';
  if(data.state==='queued')$('state-badge').textContent='В ОЧЕРЕДИ';
  pollTimer=setTimeout(()=>pollJob(id,token),2000);
}
$('download-code').addEventListener('click',()=>{if(downloadUrl)window.location.assign(downloadUrl);});

function workspaceError(message){$('workspace-error').textContent=message;$('workspace-error').hidden=!message;}
async function api(path,options){
  const response=await fetch(path,options);
  if(response.status===401){location.replace('/login');throw new Error('Войдите в приложение.');}
  const data=await response.json();
  if(!response.ok)throw new Error(data.error||'Не удалось выполнить запрос.');
  return data;
}
const jobStates={uploading:'Загрузка',queued:'В очереди',running:'Выполняется',completed:'Готово',partial:'Частично',failed:'Ошибка'};
function folder(){const n=el('span',undefined,'folder-icon');n.setAttribute('aria-hidden','true');return n;}
function drawProjects(){
  $('project-list').replaceChildren();$('project-count').textContent=projects.length;
  $('home-link').classList.toggle('active',!activeProject);
  for(const project of projects){
    const a=el('a',undefined,'project-link'+(activeProject?.id===project.id?' active':''));a.href='#project/'+project.id;a.title=project.name;
    a.addEventListener('click',event=>{event.preventDefault();closeProjectMenu();window.location.hash=a.getAttribute('href').slice(1);});
    a.addEventListener('contextmenu',event=>{event.preventDefault();openProjectMenu(project,event);});
    if(activeProject?.id===project.id)a.setAttribute('aria-current','page');
    a.append(folder(),el('span',project.name,'project-name'));
    if(project.active_count){const d=el('span',undefined,'running-dot');d.title='Есть активный анализ';a.append(d);}
    else a.append(el('span',String(project.job_count||0),'project-job-count'));
    $('project-list').append(a);
  }
  if(!projects.length)$('project-list').append(el('p','Здесь появятся ваши проекты.','sidebar-empty'));

}
async function loadProjects(){try{projects=(await api('/api/projects')).projects;drawProjects();}catch(e){workspaceError(e.message);}}
function drawHistory(){
  $('project-history').replaceChildren();
  for(const job of projectJobs){
    const item=el('div',undefined,'history-item'+(currentJobId===job.id?' active':''));item.dataset.jobId=job.id;
    const a=el('a',undefined,'history-open');a.href='#project/'+activeProject.id+'/job/'+job.id;
    a.title=job.source_path||job.filename;
    a.append(el('strong',job.filename),el('small',`${jobStates[job.state]||job.state} · ${new Date(job.created*1000).toLocaleString('ru-RU',{day:'2-digit',month:'short',hour:'2-digit',minute:'2-digit'})}`));
    if(job.source_path)a.append(el('small',job.source_path,'history-path'));
    const remove=el('button','×','history-delete');remove.type='button';remove.setAttribute('aria-label',`Удалить ${job.filename} и историю сканирования`);remove.title='Удалить APK и историю сканирования';
    remove.addEventListener('click',async()=>{
      remove.disabled=true;
      try{
        await api('/api/jobs/'+job.id,{method:'DELETE'});
        if(currentJobId===job.id)navigate('#project/'+activeProject.id);
        else await refreshHistory(viewVersion);
        await loadProjects();
      }catch(e){workspaceError(e.message);remove.disabled=false;}
    });
    item.append(a,remove);$('project-history').append(item);
  }
  if(!projectJobs.length)$('project-history').append(el('p','Загрузите APK или папку с APK — здесь появятся результаты каждого приложения.','history-empty'));
  clearTimeout(historyTimer);
  if(projectJobs.some(j=>['uploading','queued','running'].includes(j.state))){const token=viewVersion;historyTimer=setTimeout(()=>refreshHistory(token),3000);}
}
async function refreshHistory(token){
  if(!activeProject||token!==viewVersion)return;
  try{const data=await api('/api/projects/'+activeProject.id);if(token!==viewVersion)return;projectJobs=data.jobs;drawHistory();}catch(e){if(token===viewVersion){workspaceError(e.message);historyTimer=setTimeout(()=>refreshHistory(token),5000);}}
}
function closeMenu(){document.body.classList.remove('menu-open');$('sidebar-backdrop').hidden=true;$('open-sidebar').setAttribute('aria-expanded','false');}
function closeProjectMenu(){contextProject=null;if($('project-context-menu'))$('project-context-menu').hidden=true;}
function openProjectMenu(project,event){
  contextProject=project;
  const menu=$('project-context-menu');if(!menu)return;menu.hidden=false;
  menu.style.left=Math.max(8,Math.min(event.clientX,window.innerWidth-menu.offsetWidth-8))+'px';
  menu.style.top=Math.max(8,Math.min(event.clientY,window.innerHeight-menu.offsetHeight-8))+'px';
  $('context-rename').focus();
}
function navigate(hash){if(location.hash===hash)route();else location.hash=hash;}
async function route(){
  const token=++viewVersion;clearTimeout(pollTimer);clearTimeout(historyTimer);closeMenu();workspaceError('');setBusy(false);$('file').value='';$('folder').value='';choose(null);currentJobId=null;activeProject=null;projectJobs=[];
  const match=location.hash.match(/^#project\/([a-f0-9]{32})(?:\/(new|job\/([a-f0-9]{32})))?$/);
  if(!match){$('home-view').hidden=false;$('project-view').hidden=true;$('breadcrumb').textContent='Рабочее пространство';document.title='APK Lens · Проекты';drawProjects();return;}
  $('home-view').hidden=true;$('project-view').hidden=true;$('breadcrumb').textContent='Загрузка проекта…';
  try{
    const data=await api('/api/projects/'+match[1]);if(token!==viewVersion)return;
    activeProject=data.project;projectJobs=data.jobs;$('project-view').hidden=false;$('project-title').textContent=activeProject.name;$('breadcrumb').textContent=activeProject.name;document.title=activeProject.name+' · APK Lens';drawProjects();
    const requested=match[3];
    const job=requested?projectJobs.find(j=>j.id===requested):(match[2]==='new'?null:projectJobs[0]);
    currentJobId=job?.id||null;drawHistory();
    if(requested&&!job)error('Этот анализ не найден в проекте.');
    if(job)pollJob(job.id,token);
  }catch(e){if(token!==viewVersion)return;$('home-view').hidden=false;$('breadcrumb').textContent='Рабочее пространство';workspaceError(e.message);drawProjects();}
}
function accountInitials(login) {
  return login.split('.').map(part => part.charAt(0).toUpperCase()).join('');
}
function paintProfile(profile){displayName=profile.name;$('profile-name').textContent=displayName;$('profile-avatar').textContent=accountInitials(profile.login);}
function openDialog(mode){
  dialogMode=mode;$('dialog-error').hidden=true;
  $('dialog-title').textContent=mode==='rename'?'Переименовать проект':'Новый проект';
  $('dialog-description').textContent='Отдельное пространство для ваших APK и результатов.';
  $('name-label').textContent='Название проекта';
  $('name-input').placeholder='Например, Мобильный банк';
  $('name-input').value=mode==='rename'?(contextProject||activeProject).name:'';
  $('dialog-submit').textContent=mode==='create'?'Создать проект':'Сохранить';
  $('name-dialog').showModal();$('name-input').focus();
}
$('new-project').addEventListener('click',()=>openDialog('create'));
$('home-create').addEventListener('click',()=>openDialog('create'));
if($('rename-project'))$('rename-project').addEventListener('click',()=>{if(activeProject)openDialog('rename');});
const accountToggle=$('profile-button'), accountPanel=$('profile-actions-panel');
function setAccountMenu(open){
  accountPanel.hidden=!open;
  accountToggle.setAttribute('aria-expanded',String(open));
}
accountToggle.addEventListener('click',()=>setAccountMenu(accountPanel.hidden));
document.addEventListener('click',event=>{
  if(!event.target.closest('.profile-actions'))setAccountMenu(false);
});
accountToggle.parentElement.addEventListener('focusout',event=>{
  if(!accountToggle.parentElement.contains(event.relatedTarget))setAccountMenu(false);
});
accountToggle.parentElement.addEventListener('keydown',event=>{
  if(event.key==='Escape'&&!accountPanel.hidden){
    event.stopPropagation();
    setAccountMenu(false);
    accountToggle.focus();
  }
});
$('account-logout').addEventListener('click',async()=>{
  try{await api('/api/logout',{method:'POST'});location.replace('/login');}
  catch(error){setAccountMenu(false);workspaceError(error.message);}
});
document.addEventListener('click',event=>{if(!event.target.closest('#project-context-menu'))closeProjectMenu();});
if($('context-rename'))$('context-rename').addEventListener('click',()=>{if(contextProject){const target=contextProject;closeProjectMenu();contextProject=target;openDialog('rename');}});
if($('context-delete'))$('context-delete').addEventListener('click',async()=>{
  const target=contextProject;closeProjectMenu();
  if(!target||!window.confirm(`Удалить проект «${target.name}» вместе с его анализами и ZIP-файлами?`))return;
  try{await api('/api/projects/'+target.id,{method:'DELETE'});if(activeProject?.id===target.id)navigate('#');await loadProjects();}
  catch(error){workspaceError(error.message);}
});
for(const id of ['dialog-close','dialog-cancel'])$(id).addEventListener('click',()=>$('name-dialog').close());
$('name-form').addEventListener('submit',async e=>{
  e.preventDefault();const name=$('name-input').value.trim();
  if(!name){$('dialog-error').textContent='Введите имя.';$('dialog-error').hidden=false;return;}
  const mode=dialogMode, projectId=mode==='rename'?(contextProject||activeProject)?.id:activeProject?.id, token=viewVersion;
  $('dialog-submit').disabled=true;
  try{
    const path=mode==='rename'?'/api/projects/'+projectId:'/api/projects';
    const data=await api(path,{method:mode==='create'?'POST':'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({name})});
    $('name-dialog').close();
    await loadProjects();if(mode==='create')navigate('#project/'+data.id);else if(token===viewVersion&&activeProject?.id===projectId){activeProject=data;$('project-title').textContent=data.name;$('breadcrumb').textContent=data.name;document.title=data.name+' · APK Lens';drawProjects();}contextProject=null;
  }catch(e){$('dialog-error').textContent=e.message;$('dialog-error').hidden=false;}
  finally{$('dialog-submit').disabled=false;}
});
if($('new-analysis'))$('new-analysis').addEventListener('click',()=>{if(activeProject)navigate('#project/'+activeProject.id+'/new');});
$('open-sidebar').addEventListener('click',()=>{document.body.classList.add('menu-open');$('sidebar-backdrop').hidden=false;$('open-sidebar').setAttribute('aria-expanded','true');$('new-project').focus();});
$('close-sidebar').addEventListener('click',closeMenu);$('sidebar-backdrop').addEventListener('click',closeMenu);
window.addEventListener('keydown',e=>{if(e.key==='Escape'){closeMenu();closeProjectMenu();}});
window.addEventListener('hashchange',route);
loadProjects();api('/api/profile').then(paintProfile).catch(e=>workspaceError(e.message));route();
