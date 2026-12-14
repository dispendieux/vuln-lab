// VULN-02 : XSS, le contenu d'une note est injecté tel quel comme HTML.
async function loadNote(id, token) {
  const res = await fetch(`/notes/${id}`, { headers: { Authorization: `Bearer ${token}` } });
  const note = await res.json();
  const el = document.getElementById("notes");
  el.innerHTML = note.content;
}
window.loadNote = loadNote;
