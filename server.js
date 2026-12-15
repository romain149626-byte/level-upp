
const express = require("express");
const { Pool } = require("pg");
const bcrypt = require("bcryptjs");
const crypto = require("crypto");
const path = require("path");

const app = express();
const PORT = process.env.PORT || 10000;

if (!process.env.DATABASE_URL) {
  console.error("ERREUR : DATABASE_URL manque dans les variables Render.");
  process.exit(1);
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.NODE_ENV === "production"
    ? { rejectUnauthorized: false }
    : false
});

app.use(express.json({ limit: "1mb" }));

const PUBLIC_DIR = path.join(__dirname, "public");
app.use(express.static(PUBLIC_DIR));

function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}

function cookieOptions() {
  return [
    "HttpOnly",
    "Path=/",
    "SameSite=Lax",
    "Max-Age=2592000",
    ...(process.env.NODE_ENV === "production" ? ["Secure"] : [])
  ].join("; ");
}

function readCookie(req, name) {
  const cookies = (req.headers.cookie || "").split(";");
  for (const item of cookies) {
    const index = item.indexOf("=");
    if (index < 0) continue;
    if (item.slice(0, index).trim() === name) {
      return decodeURIComponent(item.slice(index + 1).trim());
    }
  }
  return null;
}

async function createSession(res, userId) {
  const token = crypto.randomBytes(32).toString("hex");
  const expires = new Date(Date.now() + 30 * 24 * 60 * 60 * 1000);

  await pool.query(
    `INSERT INTO sessions (token_hash, user_id, expires_at)
     VALUES ($1, $2, $3)`,
    [hashToken(token), userId, expires]
  );

  res.setHeader("Set-Cookie", `levelup_session=${token}; ${cookieOptions()}`);
}

async function requireUser(req, res, next) {
  try {
    const token = readCookie(req, "levelup_session");
    if (!token) {
      return res.status(401).json({ error: "Connecte-toi pour continuer." });
    }

    const result = await pool.query(
      `SELECT users.id, users.username, users.email, users.bio, users.color
       FROM sessions
       JOIN users ON users.id = sessions.user_id
       WHERE sessions.token_hash = $1 AND sessions.expires_at > NOW()`,
      [hashToken(token)]
    );

    if (!result.rows.length) {
      return res.status(401).json({ error: "Session expirée. Reconnecte-toi." });
    }

    req.user = result.rows[0];
    next();
  } catch (error) {
    next(error);
  }
}

function asyncRoute(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}

async function initDatabase() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      username VARCHAR(20) NOT NULL,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      bio VARCHAR(120) NOT NULL DEFAULT '',
      color VARCHAR(20) NOT NULL DEFAULT '#7c5cff',
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE UNIQUE INDEX IF NOT EXISTS users_username_lower
    ON users (LOWER(username));

    CREATE TABLE IF NOT EXISTS groups (
      id BIGSERIAL PRIMARY KEY,
      code VARCHAR(6) NOT NULL UNIQUE,
      created_by TEXT NOT NULL REFERENCES users(id),
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE TABLE IF NOT EXISTS group_members (
      group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
      user_id TEXT NOT NULL UNIQUE REFERENCES users(id) ON DELETE CASCADE,
      joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      PRIMARY KEY (group_id, user_id)
    );

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at TIMESTAMPTZ NOT NULL
    );

    CREATE TABLE IF NOT EXISTS challenges (
      id BIGSERIAL PRIMARY KEY,
      group_id BIGINT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
      from_user TEXT NOT NULL REFERENCES users(id),
      to_user TEXT NOT NULL REFERENCES users(id),
      title TEXT NOT NULL,
      message TEXT NOT NULL DEFAULT '',
      due DATE,
      done BOOLEAN NOT NULL DEFAULT FALSE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
      completed_at TIMESTAMPTZ
    );

    CREATE TABLE IF NOT EXISTS notifications (
      id BIGSERIAL PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      text TEXT NOT NULL,
      sub TEXT NOT NULL DEFAULT '',
      unread BOOLEAN NOT NULL DEFAULT TRUE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );

    CREATE INDEX IF NOT EXISTS challenges_group_idx
    ON challenges(group_id, created_at DESC);

    CREATE INDEX IF NOT EXISTS notifications_user_idx
    ON notifications(user_id, created_at DESC);
  `);

  console.log("Base de données LEVEL UP prête.");
}

app.get("/health", (req, res) => {
  res.status(200).send("LEVEL UP fonctionne !");
});

// CRÉATION DE COMPTE
app.post("/api/register", asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim();
  const email = String(req.body.email || "").trim().toLowerCase();
  const password = String(req.body.password || "");

  if (!/^[a-zA-Z0-9_-]{2,20}$/.test(username)) {
    return res.status(400).json({
      error: "Ton identifiant doit contenir 2 à 20 caractères : lettres, chiffres, _ ou -."
    });
  }

  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    return res.status(400).json({ error: "Adresse e-mail invalide." });
  }

  if (password.length < 8) {
    return res.status(400).json({
      error: "Ton mot de passe doit contenir au moins 8 caractères."
    });
  }

  const id = crypto.randomUUID();
  const passwordHash = await bcrypt.hash(password, 12);

  try {
    await pool.query(
      `INSERT INTO users (id, username, email, password_hash)
       VALUES ($1, $2, $3, $4)`,
      [id, username, email, passwordHash]
    );
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({
        error: "Cet identifiant ou cette adresse e-mail est déjà utilisé."
      });
    }
    throw error;
  }

  await createSession(res, id);
  res.json({ ok: true });
}));

// CONNEXION
app.post("/api/login", asyncRoute(async (req, res) => {
  const identifier = String(req.body.id || "").trim();
  const password = String(req.body.password || "");

  const result = await pool.query(
    `SELECT id, password_hash FROM users
     WHERE LOWER(username) = LOWER($1) OR LOWER(email) = LOWER($1)
     LIMIT 1`,
    [identifier]
  );

  if (!result.rows.length ||
      !(await bcrypt.compare(password, result.rows[0].password_hash))) {
    return res.status(401).json({
      error: "Identifiant, e-mail ou mot de passe incorrect."
    });
  }

  await createSession(res, result.rows[0].id);
  res.json({ ok: true });
}));

// DÉCONNEXION
app.post("/api/logout", asyncRoute(async (req, res) => {
  const token = readCookie(req, "levelup_session");

  if (token) {
    await pool.query(
      "DELETE FROM sessions WHERE token_hash = $1",
      [hashToken(token)]
    );
  }

  res.setHeader(
    "Set-Cookie",
    "levelup_session=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0"
  );

  res.json({ ok: true });
}));

// ÉTAT DU COMPTE ET DU GROUPE
app.get("/api/state", requireUser, asyncRoute(async (req, res) => {
  const me = req.user;

  const membership = await pool.query(
    `SELECT groups.id, groups.code
     FROM group_members
     JOIN groups ON groups.id = group_members.group_id
     WHERE group_members.user_id = $1`,
    [me.id]
  );

  if (!membership.rows.length) {
    return res.json({
      me,
      group: null,
      members: [],
      challenges: [],
      notifs: []
    });
  }

  const group = membership.rows[0];

  const membersResult = await pool.query(
    `SELECT users.id, users.username, users.bio, users.color
     FROM group_members
     JOIN users ON users.id = group_members.user_id
     WHERE group_members.group_id = $1
     ORDER BY group_members.joined_at ASC`,
    [group.id]
  );

  const challengesResult = await pool.query(
    `SELECT id, from_user AS "from", to_user AS "to",
            title, message, due::text AS due, done
     FROM challenges
     WHERE group_id = $1
     ORDER BY created_at DESC`,
    [group.id]
  );

  const notifsResult = await pool.query(
    `SELECT text, sub, unread
     FROM notifications
     WHERE user_id = $1
     ORDER BY created_at DESC
     LIMIT 30`,
    [me.id]
  );

  res.json({
    me,
    group: { id: group.id, code: group.code },
    members: membersResult.rows,
    challenges: challengesResult.rows,
    notifs: notifsResult.rows
  });
}));

// CRÉER UN GROUPE
app.post("/api/group/create", requireUser, asyncRoute(async (req, res) => {
  const existing = await pool.query(
    "SELECT group_id FROM group_members WHERE user_id = $1",
    [req.user.id]
  );

  if (existing.rows.length) {
    return res.status(409).json({ error: "Tu fais déjà partie d'un groupe." });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    let code;
    let inserted = false;

    for (let attempt = 0; attempt < 10; attempt++) {
      code = crypto.randomBytes(4).toString("hex").slice(0, 6).toUpperCase();

      const result = await client.query(
        `INSERT INTO groups (code, created_by)
         VALUES ($1, $2)
         ON CONFLICT (code) DO NOTHING
         RETURNING id`,
        [code, req.user.id]
      );

      if (result.rows.length) {
        const groupId = result.rows[0].id;

        await client.query(
          "INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)",
          [groupId, req.user.id]
        );

        inserted = true;
        break;
      }
    }

    if (!inserted) {
      throw new Error("Impossible de générer un code. Réessaie.");
    }

    await client.query("COMMIT");
    res.json({ ok: true, code });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// REJOINDRE UN GROUPE AVEC UN CODE
app.post("/api/group/join", requireUser, asyncRoute(async (req, res) => {
  const code = String(req.body.code || "").trim().toUpperCase();

  if (!/^[A-Z0-9]{6}$/.test(code)) {
    return res.status(400).json({ error: "Le code doit contenir 6 caractères." });
  }

  const client = await pool.connect();

  try {
    await client.query("BEGIN");

    const already = await client.query(
      "SELECT group_id FROM group_members WHERE user_id = $1",
      [req.user.id]
    );

    if (already.rows.length) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Tu es déjà dans un groupe." });
    }

    const groupResult = await client.query(
      "SELECT id FROM groups WHERE code = $1 FOR UPDATE",
      [code]
    );

    if (!groupResult.rows.length) {
      await client.query("ROLLBACK");
      return res.status(404).json({ error: "Code de groupe introuvable." });
    }

    const groupId = groupResult.rows[0].id;

    const countResult = await client.query(
      "SELECT COUNT(*)::int AS total FROM group_members WHERE group_id = $1",
      [groupId]
    );

    if (countResult.rows[0].total >= 3) {
      await client.query("ROLLBACK");
      return res.status(409).json({ error: "Ce groupe est déjà complet (3 membres)." });
    }

    await client.query(
      "INSERT INTO group_members (group_id, user_id) VALUES ($1, $2)",
      [groupId, req.user.id]
    );

    await client.query(
      `INSERT INTO notifications (user_id, text, sub)
       SELECT user_id, $2, $3
       FROM group_members
       WHERE group_id = $1 AND user_id <> $4`,
      [groupId, req.user.username + " a rejoint le groupe.", "Nouveau membre", req.user.id]
    );

    await client.query("COMMIT");
    res.json({ ok: true });
  } catch (error) {
    await client.query("ROLLBACK");
    throw error;
  } finally {
    client.release();
  }
}));

// MODIFIER LE PROFIL
app.put("/api/profile", requireUser, asyncRoute(async (req, res) => {
  const username = String(req.body.username || "").trim();
  const bio = String(req.body.bio || "").trim();
  const color = String(req.body.color || "#7c5cff");

  if (!/^[a-zA-Z0-9_-]{2,20}$/.test(username)) {
    return res.status(400).json({ error: "Pseudo invalide (2 à 20 caractères)." });
  }

  if (bio.length > 120) {
    return res.status(400).json({ error: "La description est trop longue." });
  }

  const allowedColors = [
    "#7c5cff", "#22d3ee", "#f0a35e", "#6ee7a0", "#f472b6"
  ];

  if (!allowedColors.includes(color)) {
    return res.status(400).json({ error: "Couleur non autorisée." });
  }

  try {
    await pool.query(
      "UPDATE users SET username = $1, bio = $2, color = $3 WHERE id = $4",
      [username, bio, color, req.user.id]
    );
  } catch (error) {
    if (error.code === "23505") {
      return res.status(409).json({ error: "Ce pseudo est déjà utilisé." });
    }
    throw error;
  }

  res.json({ ok: true });
}));

// ENVOYER UN DÉFI
app.post("/api/challenges", requireUser, asyncRoute(async (req, res) => {
  const title = String(req.body.title || "").trim();
  const message = String(req.body.message || "").trim();
  const to = String(req.body.to || "");
  const due = req.body.due ? String(req.body.due) : null;

  if (!title || title.length > 120) {
    return res.status(400).json({ error: "Le titre doit contenir de 1 à 120 caractères." });
  }

  if (message.length > 2000) {
    return res.status(400).json({ error: "Le message est trop long." });
  }

  if (due && !/^\d{4}-\d{2}-\d{2}$/.test(due)) {
    return res.status(400).json({ error: "Date invalide." });
  }

  const membership = await pool.query(
    "SELECT group_id FROM group_members WHERE user_id = $1",
    [req.user.id]
  );

  if (!membership.rows.length) {
    return res.status(400).json({ error: "Crée ou rejoins d'abord un groupe." });
  }

  const groupId = membership.rows[0].group_id;

  const recipient = await pool.query(
    "SELECT username FROM group_members JOIN users ON users.id = group_members.user_id WHERE group_id = $1 AND user_id = $2",
    [groupId, to]
  );

  if (!recipient.rows.length || to === req.user.id) {
    return res.status(400).json({ error: "Choisis un autre membre de ton groupe." });
  }

  await pool.query(
    `INSERT INTO challenges (group_id, from_user, to_user, title, message, due)
     VALUES ($1, $2, $3, $4, $5, $6)`,
    [groupId, req.user.id, to, title, message, due]
  );

  await pool.query(
    `INSERT INTO notifications (user_id, text, sub)
     VALUES ($1, $2, $3)`,
    [to, req.user.username + " t'a envoyé un défi : " + title, due ? "À faire pour le " + due : "Nouveau défi"]
  );

  res.json({ ok: true });
}));

// MARQUER UN DÉFI TERMINÉ
app.post("/api/challenges/:id/done", requireUser, asyncRoute(async (req, res) => {
  const result = await pool.query(
    `UPDATE challenges
     SET done = TRUE, completed_at = NOW()
     WHERE id = $1
       AND to_user = $2
       AND done = FALSE
       AND group_id IN (
         SELECT group_id FROM group_members WHERE user_id = $2
       )
     RETURNING from_user, title`,
    [req.params.id, req.user.id]
  );

  if (!result.rows.length) {
    return res.status(404).json({
      error: "Défi introuvable ou déjà terminé."
    });
  }

  const challenge = result.rows[0];

  await pool.query(
    `INSERT INTO notifications (user_id, text, sub)
     VALUES ($1, $2, $3)`,
    [challenge.from_user, req.user.username + " a terminé ton défi : " + challenge.title, "Défi terminé"]
  );

  res.json({ ok: true });
}));

// MARQUER LES NOTIFICATIONS COMME LUES
app.post("/api/notifs/read", requireUser, asyncRoute(async (req, res) => {
  await pool.query(
    "UPDATE notifications SET unread = FALSE WHERE user_id = $1",
    [req.user.id]
  );

  res.json({ ok: true });
}));

// PAGE D'ACCUEIL
app.get("/", (req, res) => {
  res.sendFile(path.join(PUBLIC_DIR, "index.html"));
});

// ERREURS API
app.use("/api", (req, res) => {
  res.status(404).json({ error: "Fonction introuvable sur le serveur." });
});

app.use((error, req, res, next) => {
  console.error("Erreur serveur :", error);
  if (res.headersSent) return next(error);

  res.status(500).json({
    error: "Erreur serveur. Vérifie les journaux Render."
  });
});

initDatabase()
  .then(() => {
    app.listen(PORT, "0.0.0.0", () => {
      console.log("LEVEL UP lancé sur le port " + PORT);
    });
  })
  .catch(error => {
    console.error("Impossible de démarrer LEVEL UP :", error);
    process.exit(1);
  });
