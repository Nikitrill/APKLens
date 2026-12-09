/* Static analysis views. All APK-derived content is inserted as text. */
window.SecurityResults = (() => {
  const names = {mobsf:'MobSF',apkleaks:'APKLeaks',drozer:'Drozer · Static',semgrep:'Semgrep',mariana:'Mariana Trench'};
  const statuses = {completed:'Проверки выполнены',running:'Выполняется',partial:'Частично',skipped:'Нет входных данных',failed:'Ошибка анализа',not_run:'Не выполнялся'};
  const levels = {high:'Высокая',medium:'Средняя',low:'Низкая',info:'Информация'};
  const confidence = {high:'Высокая',medium:'Средняя',low:'Низкая'};
  let previous = '', selected = 'mobsf';
  const node = (tag, text, cls) => {
    const n = document.createElement(tag);
    if(text !== undefined)n.textContent = text;
    if(cls)n.className = cls;
    return n;
  };
  function activate(id, focus=false){
    selected=id;
    for(const key of Object.keys(names)){
      const button=document.getElementById('security-tab-'+key);
      if(!button)continue;
      button.setAttribute('aria-selected',String(key===id));
      button.tabIndex=key===id?0:-1;
      document.getElementById('security-panel-'+key).hidden=key!==id;
      if(focus&&key===id)button.focus();
    }
  }
  function panel(engine,jobId){
    const section=node('div',undefined,'security-panel');
    section.id='security-panel-'+engine.id;
    section.setAttribute('role','tabpanel');
    section.setAttribute('aria-labelledby','security-tab-'+engine.id);
    const heading=node('div',undefined,'security-engine-heading');
    const statusText=engine.id==='mobsf'&&engine.status==='completed'?'Отчёт получен':statuses[engine.status]||engine.status;
    heading.append(node('h3',engine.name),node('span',statusText,'security-status '+engine.status));
    if(engine.id==='mariana'){
      section.append(heading);
      for(const message of engine.limitations||[])section.append(node('p',message,'muted'));
      if(typeof engine.console==='string')section.append(node('pre',engine.console,'mariana-console'));
      return section;
    }
    if(engine.id==='semgrep'){
      section.append(heading);
      for(const message of engine.limitations||[])section.append(node('p',message,'muted'));
      if(!engine.report)return section;
      section.append(node('p',`Semgrep ${engine.report.version||engine.version} · ${engine.ruleset||''}`,'muted'));
      const download=node('button','Скачать оригинальный JSON Semgrep');download.type='button';
      download.addEventListener('click',()=>{
        const url=URL.createObjectURL(new Blob([engine.raw_json||JSON.stringify(engine.report,null,2)],{type:'application/json'}));
        const link=node('a');link.href=url;link.download='semgrep-original.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
      });section.append(download);
      const findings=engine.report.results||[];
      section.append(node('p',`Находок: ${findings.length}`,'muted'));
      if(!findings.length&&engine.status==='completed')section.append(node('p','Выбранные правила не нашли совпадений.','muted'));
      for(const finding of findings){
        const item=node('div',undefined,'security-finding semgrep-finding');
        item.append(node('strong',finding.check_id),node('p',finding.extra?.message||''));
        item.append(node('span',finding.extra?.severity||'','security-severity '+({ERROR:'high',WARNING:'medium',INFO:'info'}[finding.extra?.severity]||'info')));
        const location=`${finding.path}:${finding.start?.line||1}:${finding.start?.col||1}`;
        if(jobId){
          const file=node('a',location,'semgrep-source');
          file.href=`/api/jobs/${encodeURIComponent(jobId)}/source?scope=output&path=${encodeURIComponent(finding.path)}`;
          file.target='_blank';file.rel='noopener';item.append(file);
        }else item.append(node('p',location));
        item.append(node('pre',finding.extra?.lines||''));
        const original=node('details');original.append(node('summary','Все поля находки'),node('pre',JSON.stringify(finding,null,2)));item.append(original);
        section.append(item);
      }
      const original=node('details');original.append(node('summary','Полный отчёт Semgrep'),node('pre',JSON.stringify(engine.report,null,2)));section.append(original);
      if(engine.console){const log=node('details');log.append(node('summary','Журнал Semgrep'),node('pre',engine.console));section.append(log);}
      return section;
    }
    if(engine.id==='mobsf'){
      section.append(heading);
      if(engine.format!=='mobsf-native-v1'){
        section.append(node('p','Этот отчёт создан прежними адаптированными правилами. Загрузите APK заново для анализа оригинальным MobSF.','muted'));
        return section;
      }
      for(const message of engine.limitations||[])section.append(node('p',message,'muted'));
      if(!engine.report)return section;
      const report=engine.report;
      section.append(node('p',`MobSF ${engine.version} · ${report.app_name||report.package_name||''}`,'muted'));
      const download=node('button','Скачать оригинальный JSON MobSF');download.type='button';
      download.addEventListener('click',()=>{
        const url=URL.createObjectURL(new Blob([engine.raw_json||JSON.stringify(report,null,2)],{type:'application/json'}));
        const link=node('a');link.href=url;link.download='mobsf-original.json';link.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
      });
      section.append(download);
      function field(key,value){
        if(value!==null&&typeof value==='object'){
          const group=node('details',undefined,'mobsf-field');
          const entries=Object.entries(value);group.append(node('summary',`${key} · ${entries.length}`));
          let loaded=false;
          group.addEventListener('toggle',()=>{
            if(!group.open||loaded)return;loaded=true;
            const body=node('div',undefined,'mobsf-fields');
            if(!entries.length)body.append(node('pre',JSON.stringify(value)));
            for(const [name,item] of entries)body.append(field(name,item));
            group.append(body);
          });return group;
        }
        const row=node('div',undefined,'mobsf-scalar');row.append(node('strong',key),node('pre',value===null?'null':String(value)));return row;
      }
      const fields=node('div',undefined,'mobsf-report');
      for(const [key,value] of Object.entries(report)){
        if(key==='urls'&&Array.isArray(value)){
          const urls=node('div',undefined,'mobsf-urls');urls.append(node('h4','URL'));
          for(const entry of value){
            for(const url of entry.urls||[]){
              const row=node('div',undefined,'mobsf-url');row.append(node('code',url));
              // MobSF HTML-escapes paths in its JSON; decode entities as inert text.
              const decoded=new DOMParser().parseFromString(entry.path||'','text/html').documentElement.textContent;
              if(jobId&&decoded){
                const file=node('a',decoded);file.href=`/api/jobs/${encodeURIComponent(jobId)}/source?path=${encodeURIComponent(decoded)}`;
                file.target='_blank';file.rel='noopener';row.append(file);
              }else row.append(node('span',decoded));
              urls.append(row);
            }
          }
          if(!value.length)urls.append(node('p','URL не найдены.','muted'));
          fields.append(urls);
        }else fields.append(field(key,value));
      }
      section.append(fields);return section;
    }
    if(engine.id==='apkleaks'&&engine.format==='apkleaks-native-v1'){
      section.append(heading);
      section.append(node('p',`APKLeaks ${engine.version||'2.6.3'}${engine.package?` · ${engine.package}`:''}`,'muted'));
      for(const message of engine.limitations||[])section.append(node('p',message,'muted'));
      if(!engine.findings.length&&!engine.results?.length)section.append(node('p',engine.status==='completed'?'** Done with nothing. ¯\\_(ツ)_/¯':'Результат APKLeaks недоступен.','muted'));
      const groups=new Map();
      for(const result of engine.results||[])if(result.matches?.length&&!groups.has(result.name))groups.set(result.name,[]);
      for(const finding of engine.findings){
        if(!groups.has(finding.name))groups.set(finding.name,[]);
        groups.get(finding.name).push(finding);
      }
      for(const [name,values] of groups){
        const group=node('details',undefined,'security-finding apkleaks-category');
        group.append(node('summary',`[${name}] · ${values.length}`));
        const list=node('div',undefined,'apkleaks-values');group.append(list);
        let shown=0;
        const more=node('button','Показать ещё');more.type='button';
        function appendValues(){
          more.remove();
          for(const finding of values.slice(shown,shown+100)){
            const item=node('details',undefined,'apkleaks-value');
            const head=node('summary');head.append(node('code','- '+finding.value));
            item.append(head);
            const locations=node('ul',undefined,'security-location');
            const files=new Map();
            for(const site of finding.locations||[]){
              if(!files.has(site.file))files.set(site.file,[]);
              files.get(site.file).push(site.line);
            }
            for(const [file,lines] of files)locations.append(node('li',file+(lines.length?' · строки '+lines.join(', '):'')));
            item.append(locations);list.append(item);
          }
          shown+=100;
          if(shown<values.length){more.textContent=`Показать ещё (${values.length-shown})`;list.append(more);}
        }
        more.addEventListener('click',appendValues);appendValues();section.append(group);
      }
      if(engine.console){const consoleView=node('details',undefined,'security-checks');consoleView.append(node('summary','Вывод APKLeaks как в консоли'),node('pre',engine.console,'apkleaks-console'));section.append(consoleView);}
      return section;
    }
    section.append(heading,node('p',`Правил выполнено: ${engine.checks_completed||0} из ${(engine.checks||[]).length}. Находок: ${engine.findings.length}.`,'muted'));
    if(engine.id==='apkleaks')section.append(node('p','Этот отчёт создан прежними адаптированными правилами. Для вывода оригинального APKLeaks загрузите APK заново.','muted'));
    if(engine.limitations?.length){
      const limitations=node('details',undefined,'security-limitations');
      limitations.open=engine.status!=='completed';
      limitations.append(node('summary','Покрытие и ограничения'));
      const list=node('ul');
      engine.limitations.forEach(text=>list.append(node('li',text)));
      limitations.append(list);section.append(limitations);
    }
    const summary=node('div',undefined,'security-counts');
    for(const [level,label] of Object.entries(levels))summary.append(node('span',`${label}: ${engine.summary?.[level]||0}`,'security-severity '+level));
    section.append(summary);
    const toolbar=node('div',undefined,'security-toolbar');
    const label=node('label','Серьёзность');label.htmlFor='security-filter-'+engine.id;
    const filter=node('select');filter.id=label.htmlFor;
    for(const [value,text] of [['all','Все находки'],...Object.entries(levels)]){
      const option=node('option',text);option.value=value;filter.append(option);
    }
    toolbar.append(label,filter);section.append(toolbar);
    const findings=node('div',undefined,'security-findings');section.append(findings);
    let count=50;
    function draw(){
      findings.replaceChildren();
      const visible=engine.findings.filter(f=>filter.value==='all'||f.severity===filter.value);
      const endpoints=engine.id==='apkleaks'?visible.filter(f=>f.rule_id==='apkleaks.url'):[];
      const individual=engine.id==='apkleaks'?visible.filter(f=>f.rule_id!=='apkleaks.url'):visible;
      if(!visible.length){
        findings.append(node('p',engine.findings.length?'Нет находок выбранной серьёзности.':
          engine.status==='failed'?'Результат анализа недоступен.':
          engine.status==='skipped'?'Для проверок не хватает исходных данных.':
          'Совпадений в проверенных файлах нет. Это не подтверждает безопасность приложения.','muted'));
      }
      for(const finding of individual.slice(0,count)){
        const item=node('details',undefined,'security-finding');
        const head=node('summary');
        head.append(node('span',finding.title),node('span',levels[finding.severity]||finding.severity,'security-severity '+finding.severity));
        item.append(head,node('p',finding.file+(finding.line?':'+finding.line:''),'security-location'));
        if(finding.element)item.append(node('p',finding.element,'security-location'));
        item.append(node('p',finding.description),node('pre',finding.evidence),
          node('p','Рекомендация: '+finding.recommendation),
          node('p',`${finding.rule_id} · Уверенность: ${confidence[finding.confidence]||finding.confidence} · Требует проверки`,'muted'));
        findings.append(item);
      }
      if(endpoints.length){
        const group=node('details',undefined,'security-finding security-endpoints');
        const head=node('summary');
        head.append(node('span',`URL / endpoints · ${endpoints.length}`),node('span',levels.info,'security-severity info'));
        const list=node('ul',undefined,'security-endpoint-list');
        for(const endpoint of endpoints){
          const row=node('li');
          row.append(node('code',endpoint.evidence),node('p',endpoint.file+(endpoint.line?':'+endpoint.line:''),'security-location'));
          list.append(row);
        }
        group.append(head,list);findings.append(group);
      }
      if(individual.length>count){
        const more=node('button',`Показать ещё (${individual.length-count})`);more.type='button';
        more.addEventListener('click',()=>{count+=50;draw();});findings.append(more);
      }
    }
    filter.addEventListener('change',()=>{count=50;draw();});draw();
    const checks=node('details',undefined,'security-checks');checks.append(node('summary','Все правила и пропущенные проверки'));
    const list=node('ul');
    for(const check of engine.checks||[]){
      const state=check.status==='completed'?`выполнена; файлов: ${check.files}; находок: ${check.matches}`:
        `${check.status==='not_applicable'?'не применяется':check.status==='partial'?'частично':'пропущена'}: ${check.reason}`;
      const item=node('li',`${check.title} — ${state} (${check.id})`);
      list.append(item);
    }
    checks.append(list);section.append(checks);
    return section;
  }
  function render(security,state,jobId){
    const root=document.getElementById('security-results');
    if(!root)return;
    const active=['running','queued','uploading'].includes(state);
    const key=JSON.stringify([security||null,active,jobId]);
    if(previous===key)return;
    previous=key;root.replaceChildren();
    root.append(node('h2','Безопасность приложения'));
    if(!security){
      root.append(node('p',active?'Проверки безопасности начнутся после декомпиляции.':
        'Для этого отчёта анализ безопасности не выполнялся. Загрузите APK заново, чтобы запустить проверки.','muted'));
      return;
    }
    root.append(node('p','Анализ безопасности','security-subtitle'));
    const tabs=node('div',undefined,'security-tabs');tabs.setAttribute('role','tablist');tabs.setAttribute('aria-label','Инструменты безопасности');
    root.append(tabs);
    for(const [id,name] of Object.entries(names)){
      const engine=security.engines.find(e=>e.id===id)||{id,name,status:'not_run',findings:[],checks:[],limitations:['Этот инструмент не запускался. Для нового анализа загрузите APK заново.']};
      const count=id==='semgrep'?(engine.report?.results?.length??'—'):engine.findings.length;
      const button=node('button',(id==='mobsf'||id==='mariana')?name:`${name} · ${engine.status==='not_run'?'—':count}`);button.type='button';button.id='security-tab-'+id;
      button.setAttribute('role','tab');button.setAttribute('aria-controls','security-panel-'+id);
      button.addEventListener('click',()=>activate(id));
      button.addEventListener('keydown',event=>{
        const ids=Object.keys(names);let index=ids.indexOf(id);
        if(event.key==='ArrowRight')index=(index+1)%ids.length;
        else if(event.key==='ArrowLeft')index=(index+ids.length-1)%ids.length;
        else if(event.key==='Home')index=0;
        else if(event.key==='End')index=ids.length-1;
        else return;
        event.preventDefault();activate(ids[index],true);
      });
      tabs.append(button);root.append(panel(engine,jobId));
    }
    activate(selected);
  }
  function reset(){previous='';selected='mobsf';document.getElementById('security-results')?.replaceChildren();}
  return {render,reset};
})();
