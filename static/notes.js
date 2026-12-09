const notesDialog=$('notes-dialog'), noteForm=$('notes-form');
let notesProject=null;
function notesEndpoint(project){return '/api/projects/'+project+'/notes';}
async function refreshNotes(project){
  const {notes}=await api(notesEndpoint(project));
  if(notesProject!==project)return;
  const list=$('notes-list');
  list.replaceChildren();
  if(!notes.length)list.append(el('p','Пока нет заметок.'));
  for(const note of notes){
    const row=el('article'), author=el('div',undefined,'note-author');
    const initials=accountInitials(note.login);
    author.append(el('span',initials,'note-avatar'),el('strong',note.author));
    row.append(author);
    const actions=el('details',undefined,'note-actions');
    const toggle=el('summary','⋮');
    toggle.setAttribute('aria-label','Действия с заметкой');
    const menu=el('div'), edit=el('button','Изменить'), remove=el('button','Удалить');
    menu.append(edit,remove);
    actions.append(toggle,menu);
    author.append(actions);
    const content=el('p',note.text);
    row.append(content);
    for(const file of note.files){
      const link=el('a',file.filename);
      link.href=notesEndpoint(project)+'/'+file.id+'/download';
      row.append(link);
    }
    const url=notesEndpoint(project)+'/'+note.id;
    edit.onclick=()=>{
      actions.open=false;
      actions.hidden=true;
      const form=el('form'), input=el('textarea'), save=el('button','Сохранить'), cancel=el('button','Отмена');
      input.value=note.text;
      input.setAttribute('aria-label','Текст заметки');
      cancel.type='button';
      cancel.onclick=()=>{form.replaceWith(content);actions.hidden=false;};
      form.append(input,save,cancel);
      content.replaceWith(form);
      input.focus();
      form.onsubmit=async event=>{
        event.preventDefault();
        save.disabled=true;
        try{
          await api(url,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({text:input.value})});
          await refreshNotes(project);
        }catch(e){$('notes-status').textContent=e.message;save.disabled=false;}
      };
    };
    remove.onclick=async()=>{
      actions.open=false;
      if(!window.confirm('Удалить заметку вместе с её вложениями?'))return;
      try{await api(url,{method:'DELETE'});await refreshNotes(project);}
      catch(e){$('notes-status').textContent=e.message;}
    };
    list.append(row);
  }
}
$('notes-open').onclick=async()=>{
  notesProject=activeProject.id;
  noteForm.reset();
  queuedFiles=[];
  drawQueue();
  $('notes-status').textContent='';
  $('notes-list').replaceChildren();
  notesDialog.showModal();
  try{await refreshNotes(notesProject);}catch(e){$('notes-status').textContent=e.message;}
};
$('notes-close').onclick=()=>notesDialog.close();
window.addEventListener('hashchange',()=>notesDialog.close());
notesDialog.addEventListener('close',()=>{notesProject=null;});
let queuedFiles=[];
function drawQueue(){
  const list=$('note-queue');
  list.replaceChildren();
  queuedFiles.forEach((file,index)=>{
    const row=el('li'), remove=el('button','×');
    remove.type='button';
    remove.setAttribute('aria-label','Убрать '+file.name);
    remove.onclick=()=>{queuedFiles.splice(index,1);drawQueue();};
    row.append(el('span',file.name),remove);
    list.append(row);
  });
  $('note-send').textContent=queuedFiles.length?'Загрузить ('+queuedFiles.length+')':'Отправить';
}
$('note-files').onchange=event=>{
  const files=[...event.target.files];
  event.target.value='';
  const oversized=files.filter(file=>file.size>1024**3);
  $('notes-status').textContent=oversized.length?'Больше 1 GiB: '+oversized.map(file=>file.name).join(', '):'';
  queuedFiles.push(...files.filter(file=>file.size<=1024**3));
  drawQueue();
};
noteForm.onsubmit=async event=>{
  event.preventDefault();
  const project=notesProject, status=$('notes-status'), text=$('note-text');
  if(!text.value.trim()&&!queuedFiles.length){status.textContent='Введите текст или добавьте файлы.';return;}
  const data=new FormData();
  data.append('text',text.value);
  for(const file of queuedFiles)data.append('files',file,file.name);
  const controls=[...noteForm.elements,$('notes-close')];
  controls.forEach(control=>control.disabled=true);
  const preventClose=event=>event.preventDefault();
  notesDialog.addEventListener('cancel',preventClose);
  status.textContent='Отправка…';
  try{
    await api(notesEndpoint(project),{method:'POST',body:data});
    if(notesProject!==project)return;
    text.value='';
    queuedFiles=[];
    drawQueue();
    status.textContent='Сохранено';
    await refreshNotes(project);
  }catch(e){if(notesProject===project)status.textContent=e.message;}
  finally{
    controls.forEach(control=>control.disabled=false);
    notesDialog.removeEventListener('cancel',preventClose);
  }
};
