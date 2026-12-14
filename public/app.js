// VULN-02 corrigée : textContent insère du texte, jamais du HTML interprété.
async function loadNote(id, token) {
  const res = await fetch(`/notes/${id}`, { headers: { Authorization: `Bearer ${token}` } });
  const note = await res.json();
  const el = document.getElementById("notes");
  el.textContent = note.content;
}
window.loadNote = loadNote;
