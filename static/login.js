document.body.classList.toggle('dark-theme',localStorage.getItem('apk-lens-theme')==='dark');
document.querySelector('form').onsubmit=async event=>{
  event.preventDefault();
  const form=event.target;
  try {
    const response=await fetch('/login',{method:'POST',body:new FormData(form)});
    if (!response.ok) throw new Error((await response.json()).error);
    location.replace('/'+location.hash);
  } catch(error){form.querySelector('[role=alert]').textContent=error.message;}
};
