// Base SQLite en mémoire (module node:sqlite intégré, aucune dépendance native).
const { DatabaseSync } = require("node:sqlite");

const db = new DatabaseSync(":memory:");

db.exec(`
  CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password TEXT);
  CREATE TABLE notes (id INTEGER PRIMARY KEY, owner TEXT, title TEXT, content TEXT);
  INSERT INTO users (username, password) VALUES ('alice', 'alice-demo'), ('bob', 'bob-demo');
  INSERT INTO notes (owner, title, content) VALUES
    ('alice', 'Courses', 'Lait, pain'),
    ('bob', 'Privé', 'Note confidentielle de Bob');
`);

module.exports = db;
