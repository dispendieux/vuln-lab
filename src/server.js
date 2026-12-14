// API de notes VOLONTAIREMENT vulnérable. Chaque faille porte un identifiant
// VULN-xx, repris dans TRIAGE.md. Ne jamais déployer ce code.
const express = require("express");
const jwt = require("jsonwebtoken");
const _ = require("lodash");
const { execFileSync } = require("node:child_process");
const db = require("./db");

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "10kb" }));
app.use((req, res, next) => {
  res.set({
    "Content-Security-Policy": "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
  });
  next();
});
app.use(express.static("public"));

// VULN-04 corrigée : le secret vient de l'environnement ; sans lui, l'API refuse de démarrer.
const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  throw new Error("JWT_SECRET manquant ou trop court (32 caractères minimum)");
}
const JWT_OPTS = { algorithm: "HS256", expiresIn: "1h" };

function auth(req, res, next) {
  const token = (req.headers.authorization || "").replace("Bearer ", "");
  try {
    req.user = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] });
    next();
  } catch {
    res.status(401).json({ error: "non authentifié" });
  }
}

app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const user = db
    .prepare("SELECT username FROM users WHERE username = ? AND password = ?")
    .get(username, password);
  if (!user) return res.status(401).json({ error: "identifiants invalides" });
  res.json({ token: jwt.sign({ username: user.username }, JWT_SECRET, JWT_OPTS) });
});

// VULN-01 corrigée : requête paramétrée, la valeur ne peut plus modifier la structure SQL.
app.get("/notes/search", auth, (req, res) => {
  const q = String(req.query.q || "");
  const rows = db
    .prepare("SELECT id, title FROM notes WHERE owner = ? AND title LIKE '%' || ? || '%'")
    .all(req.user.username, q);
  res.json(rows);
});

// VULN-05 corrigée : la note n'est renvoyée qu'à son propriétaire (404 sinon, pour ne rien révéler).
app.get("/notes/:id", auth, (req, res) => {
  const note = db
    .prepare("SELECT id, title, content FROM notes WHERE id = ? AND owner = ?")
    .get(req.params.id, req.user.username);
  if (!note) return res.status(404).json({ error: "introuvable" });
  res.json(note);
});

app.post("/notes", auth, (req, res) => {
  const { title, content } = req.body;
  const info = db
    .prepare("INSERT INTO notes (owner, title, content) VALUES (?, ?, ?)")
    .run(req.user.username, title, content);
  res.status(201).json({ id: info.lastInsertRowid });
});

// Tri des notes : la colonne vient d'une liste blanche, jamais directement de l'utilisateur.
const SORTS = { titre: "title ASC", recent: "id DESC" };
app.get("/notes", auth, (req, res) => {
  const order = SORTS[req.query.sort] || "id ASC";
  // Faux positif trié (TRIAGE.md, FP-01) : `order` ne peut valoir qu'une valeur de SORTS.
  // nosemgrep: sql-string-concat-js
  const rows = db.prepare("SELECT id, title FROM notes WHERE owner = ? ORDER BY " + order).all(req.user.username);
  res.json(rows);
});

// Faux positif attendu : la requête est concaténée, mais avec une constante du code,
// jamais avec une entrée utilisateur.
const STATS_TABLE = "notes";
app.get("/stats", (req, res) => {
  const row = db.prepare("SELECT COUNT(*) AS total FROM " + STATS_TABLE).get();
  res.json(row);
});

// VULN-06 corrigée : liste blanche de caractères + execFile sans shell (pas de ; | && possibles).
const HOST_RE = /^[a-zA-Z0-9.-]{1,253}$/;
app.get("/diag/ping", auth, (req, res) => {
  const host = String(req.query.host || "");
  if (!HOST_RE.test(host)) return res.status(400).json({ error: "hôte invalide" });
  try {
    const out = execFileSync("ping", ["-c", "1", "--", host], { timeout: 3000 });
    res.type("text/plain").send(out);
  } catch {
    res.status(502).json({ error: "hôte injoignable" });
  }
});

// lodash n'est utilisé que pour _.get : la fonction vulnérable (_.template) n'est jamais appelée.
app.get("/me", auth, (req, res) => {
  res.json({ username: _.get(req, "user.username", "inconnu") });
});

const port = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(port, () => console.log(`vuln-lab sur http://localhost:${port}`));
}

module.exports = app;
