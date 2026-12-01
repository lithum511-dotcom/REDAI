
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const SQLiteStore = require("connect-sqlite3")(session);
const Database = require("better-sqlite3");
const bcrypt = require("bcryptjs");
const nodemailer = require("nodemailer");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const crypto = require("crypto");
const path = require("path");
const fs = require("fs");
const { GoogleGenAI } = require("@google/genai");

const app = express();
const PORT = process.env.PORT || 3000;
const BASE_URL = (
  process.env.BASE_URL || `http://localhost:${PORT}`
).replace(/\/$/, "");

const DATA_DIR =
  process.env.DATA_DIR || path.join(__dirname, "data");

fs.mkdirSync(DATA_DIR, { recursive: true });

if (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32) {
  console.error("Set a 32+ character SESSION_SECRET in .env");
  process.exit(1);
}

const db = new Database(
  path.join(DATA_DIR, "red-ai.sqlite")
);

db.pragma("journal_mode = WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  verified INTEGER DEFAULT 0,
  session_version INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  token_hash TEXT UNIQUE NOT NULL,
  purpose TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  role TEXT NOT NULL,
  content TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const ai = process.env.GEMINI_API_KEY
  ? new GoogleGenAI({
      apiKey: process.env.GEMINI_API_KEY
    })
  : null;

const mailReady = Boolean(
  process.env.SMTP_HOST &&
  process.env.SMTP_USER &&
  process.env.SMTP_PASS
);

const mailer = mailReady
  ? nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: Number(process.env.SMTP_PORT || 465),
      secure: process.env.SMTP_SECURE !== "false",
      auth: {
        user: process.env.SMTP_USER,
        pass: process.env.SMTP_PASS
      }
    })
  : null;

app.disable("x-powered-by");

if (process.env.NODE_ENV === "production") {
  app.set("trust proxy", 1);
}

app.use(helmet({
  contentSecurityPolicy: false
}));

app.use(express.json({ limit: "1mb" }));

app.use(session({
  name: "redai.sid",
  store: new SQLiteStore({
    db: "sessions.sqlite",
    dir: DATA_DIR
  }),
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: process.env.NODE_ENV === "production",
    maxAge: 7 * 24 * 60 * 60 * 1000
  }
}));

const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 20
});

app.use("/api/signup", limiter);
app.use("/api/login", limiter);
app.use("/api/forgot-password", limiter);

function hashToken(token) {
  return crypto
    .createHash("sha256")
    .update(token)
    .digest("hex");
}

function makeToken() {
  return crypto.randomBytes(32).toString("hex");
}

function validEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

async function sendMail(to, subject, html) {
  if (!mailer) {
    throw new Error("SMTP not configured");
  }

  await mailer.sendMail({
    from: process.env.MAIL_FROM || process.env.SMTP_USER,
    to,
    subject,
    html
  });
}

async function createToken(userId, purpose, minutes) {
  db.prepare(
    "DELETE FROM tokens WHERE user_id=? AND purpose=?"
  ).run(userId, purpose);

  const token = makeToken();

  db.prepare(`
    INSERT INTO tokens
    (user_id,token_hash,purpose,expires_at)
    VALUES (?,?,?,?)
  `).run(
    userId,
    hashToken(token),
    purpose,
    Date.now() + minutes * 60000
  );

  return token;
}

function findToken(token, purpose) {
  if (
    typeof token !== "string" ||
    !/^[a-f0-9]{64}$/.test(token)
  ) return null;

  return db.prepare(`
    SELECT * FROM tokens
    WHERE token_hash=? AND purpose=? AND expires_at>?
  `).get(hashToken(token), purpose, Date.now());
}

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({
      error: "Please login first."
    });
  }

  const user = db.prepare(`
    SELECT id,email,verified,session_version
    FROM users WHERE id=?
  `).get(req.session.userId);

  if (
    !user ||
    !user.verified ||
    user.session_version !== req.session.sessionVersion
  ) {
    return req.session.destroy(() => {
      res.status(401).json({
        error: "Session expired. Login again."
      });
    });
  }

  req.user = user;
  next();
}

app.post("/api/signup", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim().toLowerCase();

    const password = String(req.body.password || "");

    if (!validEmail(email)) {
      return res.status(400).json({
        error: "Invalid email address."
      });
    }

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be 8-128 characters."
      });
    }

    if (!mailer) {
      return res.status(503).json({
        error: "Configure SMTP in .env first."
      });
    }

    const existing = db.prepare(
      "SELECT id FROM users WHERE email=?"
    ).get(email);

    if (existing) {
      return res.status(409).json({
        error: "Email already registered."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    const result = db.prepare(`
      INSERT INTO users(email,password_hash)
      VALUES (?,?)
    `).run(email, passwordHash);

    const token = await createToken(
      result.lastInsertRowid,
      "verify",
      1440
    );

    const link =
      `${BASE_URL}/api/verify?token=${token}`;

    await sendMail(
      email,
      "Verify RED AI Account",
      `<p>Welcome to RED AI.</p>
       <p><a href="${link}">Verify your email</a></p>`
    );

    res.json({
      message: "Account created. Check your email."
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Signup failed. Check server settings."
    });
  }
});

app.post("/api/resend-verification", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim().toLowerCase();

    if (!validEmail(email) || !mailer) {
      return res.status(400).json({
        error: "Check email and SMTP settings."
      });
    }

    const user = db.prepare(
      "SELECT id,verified FROM users WHERE email=?"
    ).get(email);

    if (user && !user.verified) {
      const token = await createToken(
        user.id,
        "verify",
        1440
      );

      await sendMail(
        email,
        "Verify RED AI Account",
        `<a href="${BASE_URL}/api/verify?token=${token}">
        Verify your email</a>`
      );
    }

    res.json({
      message: "If verification is required, an email has been sent."
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Email sending failed."
    });
  }
});

app.get("/api/verify", (req, res) => {
  const row = findToken(req.query.token, "verify");

  if (!row) {
    return res.status(400).send(
      "Verification link invalid or expired."
    );
  }

  db.prepare(
    "UPDATE users SET verified=1 WHERE id=?"
  ).run(row.user_id);

  db.prepare(
    "DELETE FROM tokens WHERE id=?"
  ).run(row.id);

  res.redirect("/?verified=1");
});

app.post("/api/login", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim().toLowerCase();

    const password = String(req.body.password || "");

    const user = db.prepare(
      "SELECT * FROM users WHERE email=?"
    ).get(email);

    if (
      !user ||
      !(await bcrypt.compare(password, user.password_hash))
    ) {
      return res.status(401).json({
        error: "Incorrect email or password."
      });
    }

    if (!user.verified) {
      return res.status(403).json({
        error: "Verify your email before login."
      });
    }

    req.session.regenerate(error => {
      if (error) {
        return res.status(500).json({
          error: "Session error."
        });
      }

      req.session.userId = user.id;
      req.session.sessionVersion = user.session_version;

      res.json({
        message: "Login successful.",
        email: user.email
      });
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Login failed."
    });
  }
});

app.post("/api/logout", requireAuth, (req, res) => {
  req.session.destroy(() => {
    res.json({ message: "Logged out." });
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ email: req.user.email });
});

app.post("/api/forgot-password", async (req, res) => {
  try {
    const email = String(req.body.email || "")
      .trim().toLowerCase();

    if (!validEmail(email) || !mailer) {
      return res.status(400).json({
        error: "Check email and SMTP settings."
      });
    }

    const user = db.prepare(`
      SELECT id FROM users
      WHERE email=? AND verified=1
    `).get(email);

    if (user) {
      const token = await createToken(
        user.id,
        "reset",
        30
      );

      await sendMail(
        email,
        "RED AI Password Reset",
        `<p><a href="${BASE_URL}/?reset=${token}">
        Reset your password</a></p>
        <p>This link expires in 30 minutes.</p>`
      );
    }

    res.json({
      message: "If the account exists, a reset email has been sent."
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Password reset email failed."
    });
  }
});

app.post("/api/reset-password", async (req, res) => {
  try {
    const token = String(req.body.token || "");
    const password = String(req.body.password || "");

    if (password.length < 8 || password.length > 128) {
      return res.status(400).json({
        error: "Password must be 8-128 characters."
      });
    }

    const row = findToken(token, "reset");

    if (!row) {
      return res.status(400).json({
        error: "Reset link invalid or expired."
      });
    }

    const passwordHash = await bcrypt.hash(password, 12);

    db.prepare(`
      UPDATE users
      SET password_hash=?,
          session_version=session_version+1
      WHERE id=?
    `).run(passwordHash, row.user_id);

    db.prepare(
      "DELETE FROM tokens WHERE user_id=? AND purpose='reset'"
    ).run(row.user_id);

    res.json({
      message: "Password changed. Please login."
    });

  } catch (error) {
    console.error(error);
    res.status(500).json({
      error: "Password reset failed."
    });
  }
});

app.get("/api/history", requireAuth, (req, res) => {
  const messages = db.prepare(`
    SELECT role,content,created_at
    FROM messages
    WHERE user_id=?
    ORDER BY id DESC
    LIMIT 100
  `).all(req.user.id).reverse();

  res.json({ messages });
});

app.delete("/api/history", requireAuth, (req, res) => {
  db.prepare(
    "DELETE FROM messages WHERE user_id=?"
  ).run(req.user.id);

  res.json({ message: "History deleted." });
});

app.post(
  "/api/chat",
  rateLimit({
    windowMs: 60000,
    limit: 15
  }),
  requireAuth,
  async (req, res) => {
    try {
      if (!ai) {
        return res.status(503).json({
          error: "Add GEMINI_API_KEY to .env."
        });
      }

      const message = String(req.body.message || "").trim();

      if (!message || message.length > 12000) {
        return res.status(400).json({
          error: "Message must be 1-12000 characters."
        });
      }

      const history = db.prepare(`
        SELECT role,content FROM messages
        WHERE user_id=?
        ORDER BY id DESC LIMIT 20
      `).all(req.user.id).reverse();

      const contents = history.map(item => ({
        role: item.role,
        parts: [{ text: item.content }]
      }));

      contents.push({
        role: "user",
        parts: [{ text: message }]
      });

      const response = await ai.models.generateContent({
        model: process.env.GEMINI_MODEL || "gemini-2.5-flash",
        contents,
        config: {
          systemInstruction:
            "You are RED AI, a friendly helpful AI assistant. Reply in Sinhala, Singlish or English according to the user's language. Be honest and accurate."
        }
      });

      const answer =
        response.text || "No response generated.";

      const save = db.transaction(() => {
        const insert = db.prepare(`
          INSERT INTO messages(user_id,role,content)
          VALUES (?,?,?)
        `);

        insert.run(req.user.id, "user", message);
        insert.run(req.user.id, "model", answer);

        db.prepare(`
          DELETE FROM messages
          WHERE user_id=?
          AND id NOT IN (
            SELECT id FROM messages
            WHERE user_id=?
            ORDER BY id DESC LIMIT 200
          )
        `).run(req.user.id, req.user.id);
      });

      save();

      res.json({ answer });

    } catch (error) {
      console.error("Gemini error:", error);
      res.status(502).json({
        error: "AI error. Check API key and model access."
      });
    }
  }
);

app.use(express.static(
  path.join(__dirname, "public")
));

app.get("*", (req, res) => {
  res.sendFile(
    path.join(__dirname, "public", "index.html")
  );
});

app.listen(PORT, () => {
  console.log(`RED AI running at ${BASE_URL}`);
});
