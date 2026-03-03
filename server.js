const express = require("express");
const cors = require("cors");
const sqlite3 = require("sqlite3");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");
const { open } = require("sqlite");
const http = require("http");
const { Server } = require("socket.io");
const multer = require("multer");
const path = require("path");
const fs = require("fs");

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  cors: { origin: "*" },
});

app.use(cors());
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || "dev_secret";

// File upload setup
const uploadDir = "./uploads";
if (!fs.existsSync(uploadDir)) fs.mkdirSync(uploadDir);
const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadDir),
  filename: (_, file, cb) =>
    cb(null, Date.now() + "-" + file.originalname.replace(/\s+/g, "_")),
});
const upload = multer({ storage });
app.use("/uploads", express.static(uploadDir));

let db;
(async () => {
  db = await open({
    filename: "./messages.db",
    driver: sqlite3.Database,
  });

  await db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      username TEXT UNIQUE,
      password_hash TEXT
    );
    CREATE TABLE IF NOT EXISTS conversations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT
    );
    CREATE TABLE IF NOT EXISTS conversation_members (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      conversation_id INTEGER,
      user_id INTEGER
    );
    CREATE TABLE IF NOT EXISTS messages (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      conversation_id INTEGER,
      user_id INTEGER,
      content TEXT,
      file_url TEXT,
      created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    );
  `);
})();

function auth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];
  if (!token) return res.status(401).json({ error: "No token" });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch {
    res.status(401).json({ error: "Invalid token" });
  }
}

// Auth routes
app.post("/auth/signup", async (req, res) => {
  const { username, password } = req.body;
  const hash = await bcrypt.hash(password, 10);
  try {
    await db.run(
      "INSERT INTO users (username, password_hash) VALUES (?, ?)",
      username,
      hash
    );
    res.json({ success: true });
  } catch {
    res.status(400).json({ error: "User exists" });
  }
});

app.post("/auth/login", async (req, res) => {
  const { username, password } = req.body;
  const user = await db.get("SELECT * FROM users WHERE username = ?", username);
  if (!user) return res.status(400).json({ error: "Invalid login" });
  const ok = await bcrypt.compare(password, user.password_hash);
  if (!ok) return res.status(400).json({ error: "Invalid login" });
  const token = jwt.sign({ id: user.id, username }, JWT_SECRET);
  res.json({ token, username });
});

// Conversations
app.get("/conversations", auth, async (req, res) => {
  const rows = await db.all(
    `SELECT c.id, c.title
     FROM conversations c
     JOIN conversation_members m ON m.conversation_id = c.id
     WHERE m.user_id = ?`,
    req.user.id
  );
  res.json(rows);
});

app.post("/conversations", auth, async (req, res) => {
  const { title } = req.body;
  const result = await db.run(
    "INSERT INTO conversations (title) VALUES (?)",
    title
  );
  const id = result.lastID;
  await db.run(
    "INSERT INTO conversation_members (conversation_id, user_id) VALUES (?, ?)",
    id,
    req.user.id
  );
  res.json({ id, title });
});

app.delete("/conversations/:id", auth, async (req, res) => {
  const id = req.params.id;
  await db.run("DELETE FROM messages WHERE conversation_id = ?", id);
  await db.run("DELETE FROM conversation_members WHERE conversation_id = ?", id);
  await db.run("DELETE FROM conversations WHERE id = ?", id);
  io.to("conv-" + id).emit("conversationDeleted", { id });
  res.json({ success: true });
});

// Messages
app.get("/conversations/:id/messages", auth, async (req, res) => {
  const rows = await db.all(
    `SELECT m.id, m.content, m.file_url, m.created_at, u.username
     FROM messages m
     JOIN users u ON u.id = m.user_id
     WHERE m.conversation_id = ?
     ORDER BY m.created_at ASC`,
    req.params.id
  );
  res.json(rows);
});

app.post("/conversations/:id/messages", auth, async (req, res) => {
  const { content, file_url } = req.body;
  const result = await db.run(
    "INSERT INTO messages (conversation_id, user_id, content, file_url) VALUES (?, ?, ?, ?)",
    req.params.id,
    req.user.id,
    content || null,
    file_url || null
  );
  const msg = await db.get(
    `SELECT m.id, m.content, m.file_url, m.created_at, u.username
     FROM messages m
     JOIN users u ON u.id = m.user_id
     WHERE m.id = ?`,
    result.lastID
  );
  io.to("conv-" + req.params.id).emit("newMessage", {
    conversationId: req.params.id,
    message: msg,
  });
  res.json({ success: true });
});

// File upload
app.post("/upload", auth, upload.single("file"), (req, res) => {
  const url = `/uploads/${req.file.filename}`;
  res.json({ url });
});

// WebSocket events
io.on("connection", (socket) => {
  socket.on("joinConversation", (convId) => {
    socket.join("conv-" + convId);
  });
  socket.on("leaveConversation", (convId) => {
    socket.leave("conv-" + convId);
  });
});

const PORT = 3000;
server.listen(PORT, () => console.log("Backend running at http://localhost:" + PORT));
