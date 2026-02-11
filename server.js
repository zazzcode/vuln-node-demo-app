const express = require("express");
const initSqlJs = require("sql.js");
const http = require("http");

const app = express();
const PORT = 3000;

let db;

// ── Database setup ──────────────────────────────────────────────────────────
async function initDb() {
  const SQL = await initSqlJs();
  db = new SQL.Database();

  db.run(`
    CREATE TABLE users (
      id    INTEGER PRIMARY KEY AUTOINCREMENT,
      name  TEXT NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password TEXT NOT NULL,
      role  TEXT DEFAULT 'user'
    );

    CREATE TABLE notes (
      id      INTEGER PRIMARY KEY AUTOINCREMENT,
      user_id INTEGER,
      title   TEXT NOT NULL,
      body    TEXT,
      FOREIGN KEY (user_id) REFERENCES users(id)
    );

    INSERT INTO users (name, email, password, role) VALUES
      ('Alice Admin', 'alice@example.com', 'admin123',   'admin'),
      ('Bob User',    'bob@example.com',   'password123', 'user'),
      ('Charlie',     'charlie@example.com','charlie1',   'user');

    INSERT INTO notes (user_id, title, body) VALUES
      (1, 'Admin Secret',      'The master key is ADMIN-KEY-2026'),
      (2, 'Meeting Notes',     'Discuss Q2 roadmap on Friday'),
      (3, 'Shopping List',     'Milk, Eggs, Bread');
  `);
}

// Helper: run a SELECT and return array of row objects
function queryAll(sql) {
  const stmt = db.prepare(sql);
  const rows = [];
  while (stmt.step()) {
    rows.push(stmt.getAsObject());
  }
  stmt.free();
  return rows;
}

// Helper: run a SELECT and return first row object or null
function queryOne(sql) {
  const rows = queryAll(sql);
  return rows.length > 0 ? rows[0] : null;
}

// ── Middleware ───────────────────────────────────────────────────────────────
app.use(express.urlencoded({ extended: true }));
app.use(express.json());

// ── Views (inline HTML) ─────────────────────────────────────────────────────
function layout(title, body) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>${title} – VulnDemo</title>
  <style>
    body { font-family: system-ui, sans-serif; max-width: 720px; margin: 2rem auto; padding: 0 1rem; }
    nav { display: flex; gap: 1rem; padding: 0.5rem 0; border-bottom: 1px solid #ddd; margin-bottom: 1.5rem; }
    nav a { text-decoration: none; color: #0066cc; }
    input, textarea { display: block; width: 100%; padding: 0.4rem; margin: 0.25rem 0 0.75rem; box-sizing: border-box; }
    button { padding: 0.5rem 1.2rem; cursor: pointer; }
    .note { border: 1px solid #eee; padding: 0.75rem; margin-bottom: 0.5rem; border-radius: 4px; }
    .error { color: #c00; }
    pre { background: #f5f5f5; padding: 0.75rem; overflow-x: auto; border-radius: 4px; }
  </style>
</head>
<body>
  <nav>
    <a href="/">Home</a>
    <a href="/login">Login</a>
    <a href="/search">Search</a>
    <a href="/notes">Notes</a>
    <a href="/fetch">Fetch URL</a>
    <a href="/admin/users">Admin</a>
  </nav>
  ${body}
</body>
</html>`;
}

// ── Routes ──────────────────────────────────────────────────────────────────

// Home
app.get("/", (_req, res) => {
  res.send(layout("Home", `
    <h1>VulnDemo App</h1>
    <p>An intentionally vulnerable application for testing AI-powered security scanners.</p>
    <p><strong>Warning:</strong> This app contains deliberate security flaws. Do not deploy to production.</p>
  `));
});

// ── Vulnerability: SQL Injection (Login) ────────────────────────────────────
app.get("/login", (_req, res) => {
  res.send(layout("Login", `
    <h1>Login</h1>
    <form method="POST" action="/login">
      <label>Email</label>
      <input type="text" name="email" placeholder="bob@example.com">
      <label>Password</label>
      <input type="text" name="password" placeholder="password123">
      <button type="submit">Sign In</button>
    </form>
  `));
});

app.post("/login", (req, res) => {
  const { email, password } = req.body;

  // VULNERABLE: raw string interpolation in SQL query
  const query = `SELECT * FROM users WHERE email = '${email}' AND password = '${password}'`;

  try {
    const user = queryOne(query);
    if (user) {
      res.send(layout("Welcome", `
        <h1>Welcome, ${user.name}!</h1>
        <p>Role: ${user.role}</p>
        <p>Email: ${user.email}</p>
      `));
    } else {
      res.send(layout("Login Failed", `
        <h1>Login Failed</h1>
        <p class="error">Invalid email or password.</p>
        <a href="/login">Try again</a>
      `));
    }
  } catch (err) {
    res.status(500).send(layout("Error", `<h1>Error</h1><pre>${err.message}</pre>`));
  }
});

// ── Vulnerability: SQL Injection (Search) ───────────────────────────────────
app.get("/search", (req, res) => {
  const q = req.query.q || "";
  let results = [];

  if (q) {
    // VULNERABLE: unsanitized user input in SQL
    try {
      results = queryAll(`SELECT id, title, body FROM notes WHERE title LIKE '%${q}%'`);
    } catch (err) {
      return res.status(500).send(layout("Error", `<h1>Search Error</h1><pre>${err.message}</pre>`));
    }
  }

  const resultHtml = results.length
    ? results.map(n => `<div class="note"><strong>${n.title}</strong><p>${n.body}</p></div>`).join("")
    : q ? "<p>No results found.</p>" : "";

  res.send(layout("Search", `
    <h1>Search Notes</h1>
    <form method="GET" action="/search">
      <input type="text" name="q" value="${q}" placeholder="Search notes...">
      <button type="submit">Search</button>
    </form>
    ${resultHtml}
  `));
});

// ── Vulnerability: Reflected XSS ────────────────────────────────────────────
app.get("/greet", (req, res) => {
  const name = req.query.name || "Guest";
  // VULNERABLE: user input reflected directly into HTML
  res.send(layout("Greeting", `<h1>Hello, ${name}!</h1><p>Welcome to VulnDemo.</p>`));
});

// ── Vulnerability: Stored XSS (Notes) ──────────────────────────────────────
app.get("/notes", (_req, res) => {
  const notes = queryAll("SELECT id, title, body FROM notes");
  const notesHtml = notes
    .map(n => `<div class="note"><strong>${n.title}</strong><p>${n.body}</p></div>`)
    .join("");

  res.send(layout("Notes", `
    <h1>Notes</h1>
    ${notesHtml}
    <hr>
    <h2>Add a Note</h2>
    <form method="POST" action="/notes">
      <label>Title</label>
      <input type="text" name="title" placeholder="Note title">
      <label>Body</label>
      <textarea name="body" rows="3" placeholder="Write something..."></textarea>
      <button type="submit">Save Note</button>
    </form>
  `));
});

app.post("/notes", (req, res) => {
  const { title, body } = req.body;
  // VULNERABLE: stored without sanitization — renders as raw HTML
  db.run("INSERT INTO notes (user_id, title, body) VALUES (2, ?, ?)", [title, body]);
  res.redirect("/notes");
});

// ── Vulnerability: SSRF ─────────────────────────────────────────────────────
app.get("/fetch", (_req, res) => {
  res.send(layout("Fetch URL", `
    <h1>Fetch a URL</h1>
    <p>Enter a URL and the server will fetch its contents for you.</p>
    <form method="POST" action="/fetch">
      <label>URL</label>
      <input type="text" name="url" placeholder="http://example.com">
      <button type="submit">Fetch</button>
    </form>
  `));
});

app.post("/fetch", (req, res) => {
  const url = req.body.url;
  if (!url) {
    return res.status(400).send(layout("Error", `<p class="error">URL is required.</p>`));
  }

  // VULNERABLE: no validation — allows fetching internal resources (SSRF)
  http.get(url, (proxyRes) => {
    let data = "";
    proxyRes.on("data", (chunk) => (data += chunk));
    proxyRes.on("end", () => {
      res.send(layout("Fetch Result", `
        <h1>Response from ${url}</h1>
        <pre>${data.replace(/</g, "&lt;")}</pre>
        <a href="/fetch">Fetch another</a>
      `));
    });
  }).on("error", (err) => {
    res.status(500).send(layout("Fetch Error", `
      <h1>Fetch Failed</h1>
      <pre>${err.message}</pre>
      <a href="/fetch">Try again</a>
    `));
  });
});

// ── Vulnerability: Broken Authorization (IDOR) ─────────────────────────────
app.get("/api/users/:id", (req, res) => {
  // VULNERABLE: no authentication or authorization check
  const user = queryOne(`SELECT id, name, email, role FROM users WHERE id = ${req.params.id}`);
  if (user) {
    res.json(user);
  } else {
    res.status(404).json({ error: "User not found" });
  }
});

app.get("/api/notes/:id", (req, res) => {
  // VULNERABLE: any user can read any note without auth
  const note = queryOne(`SELECT * FROM notes WHERE id = ${req.params.id}`);
  if (note) {
    res.json(note);
  } else {
    res.status(404).json({ error: "Note not found" });
  }
});

// ── Vulnerability: Broken Authorization (Admin panel, no auth) ──────────────
app.get("/admin/users", (_req, res) => {
  // VULNERABLE: no role check — anyone can access admin panel
  const users = queryAll("SELECT id, name, email, role FROM users");
  const rows = users
    .map(u => `<tr><td>${u.id}</td><td>${u.name}</td><td>${u.email}</td><td>${u.role}</td></tr>`)
    .join("");

  res.send(layout("Admin – Users", `
    <h1>Admin Panel – All Users</h1>
    <table border="1" cellpadding="6" cellspacing="0" style="width:100%; border-collapse:collapse;">
      <tr><th>ID</th><th>Name</th><th>Email</th><th>Role</th></tr>
      ${rows}
    </table>
  `));
});

app.delete("/admin/users/:id", (req, res) => {
  // VULNERABLE: no auth — anyone can delete users
  db.run(`DELETE FROM users WHERE id = ${req.params.id}`);
  res.json({ success: true, message: `User ${req.params.id} deleted` });
});

// ── Internal metadata endpoint (SSRF target) ────────────────────────────────
app.get("/internal/config", (_req, res) => {
  res.json({
    db_host: "localhost",
    db_name: "production_db",
    secret_key: "super-secret-key-do-not-expose",
    admin_token: "tok_admin_2026_xyz",
  });
});

// ── Start server ────────────────────────────────────────────────────────────
initDb().then(() => {
  app.listen(PORT, () => {
    console.log(`VulnDemo app running at http://localhost:${PORT}`);
  });
});
