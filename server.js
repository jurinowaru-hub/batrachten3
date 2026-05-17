// ═══════════════════════════════════════════════════════════════
// HORLOGIA — Backend (Node.js + Express + PostgreSQL)
// Sécurité : bcrypt, JWT, rate limiting, helmet, parameterized queries
// ═══════════════════════════════════════════════════════════════

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { Pool } = require('pg');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const cors = require('cors');

require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// ── PostgreSQL Pool ──────────────────────────────────────────────
const pool = new Pool({
  host: process.env.DB_HOST || 'localhost',
  port: process.env.DB_PORT || 5432,
  database: process.env.DB_NAME || 'horlogia',
  user: process.env.DB_USER || 'postgres',
  password: process.env.DB_PASSWORD,
  ssl: process.env.DB_SSL === 'true' ? { rejectUnauthorized: false } : false,
});

// ── Middleware ───────────────────────────────────────────────────
app.use(helmet()); // Sets secure HTTP headers
app.use(express.json({ limit: '10mb' }));
app.use(express.static(path.join(__dirname, 'public')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// CORS — restrict to your domain in production
app.use(cors({
  origin: process.env.FRONTEND_URL || 'http://localhost:3000',
  credentials: true,
}));

// Rate limiting — prevents brute force & abuse
const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, // 15 min
  max: 20, // max 20 login/register attempts per 15 min per IP
  message: { error: 'Trop de tentatives. Réessayez dans 15 minutes.' },
  standardHeaders: true,
  legacyHeaders: false,
});

const apiLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 min
  max: 100,
  message: { error: 'Trop de requêtes. Ralentissez.' },
});

app.use('/api/auth', authLimiter);
app.use('/api', apiLimiter);

// ── Image Upload (multer) ────────────────────────────────────────
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join(__dirname, 'uploads', req.userId); // userId set by auth middleware
    fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname).toLowerCase();
    const safe = Date.now() + '_' + Math.random().toString(36).substr(2, 8) + ext;
    cb(null, safe);
  },
});
const upload = multer({
  storage,
  limits: { fileSize: 5 * 1024 * 1024 }, // 5MB max
  fileFilter: (req, file, cb) => {
    const allowed = ['.jpg', '.jpeg', '.png', '.webp', '.gif'];
    if (allowed.includes(path.extname(file.originalname).toLowerCase())) cb(null, true);
    else cb(new Error('Format d\'image non supporté.'));
  },
});

// ── JWT Auth Middleware ──────────────────────────────────────────
const JWT_SECRET = process.env.JWT_SECRET || 'CHANGE_THIS_IN_PRODUCTION_USE_A_LONG_RANDOM_STRING';

function authMiddleware(req, res, next) {
  const authHeader = req.headers['authorization'];
  const token = authHeader && authHeader.split(' ')[1]; // Bearer <token>
  if (!token) return res.status(401).json({ error: 'Token manquant.' });
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    req.username = decoded.username;
    next();
  } catch {
    return res.status(403).json({ error: 'Token invalide ou expiré.' });
  }
}

// ── DB Init ──────────────────────────────────────────────────────
async function initDB() {
  const client = await pool.connect();
  try {
    await client.query(`
      CREATE TABLE IF NOT EXISTS users (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        username VARCHAR(50) UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        created_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS folders (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        name VARCHAR(100) NOT NULL,
        emoji VARCHAR(10) DEFAULT '📁',
        created_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE TABLE IF NOT EXISTS watches (
        id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
        user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        folder_id UUID REFERENCES folders(id) ON DELETE SET NULL,
        name VARCHAR(200) NOT NULL,
        brand VARCHAR(100) NOT NULL,
        state VARCHAR(50) NOT NULL,
        type VARCHAR(50) NOT NULL,
        purchase_date DATE NOT NULL,
        price NUMERIC(12,2),
        image_path TEXT,
        note TEXT,
        created_at TIMESTAMPTZ DEFAULT NOW(),
        updated_at TIMESTAMPTZ DEFAULT NOW()
      );

      CREATE INDEX IF NOT EXISTS idx_watches_user ON watches(user_id);
      CREATE INDEX IF NOT EXISTS idx_folders_user ON folders(user_id);
    `);
    console.log('✅ Base de données initialisée');
  } finally {
    client.release();
  }
}

// ══════════════════════════════════════════════════════
// ROUTES — AUTH
// ══════════════════════════════════════════════════════

// POST /api/auth/register
app.post('/api/auth/register', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Champs requis.' });
  if (username.length < 3 || username.length > 50) return res.status(400).json({ error: 'Nom d\'utilisateur invalide (3–50 caractères).' });
  if (!/^[a-zA-Z0-9_.\-]+$/.test(username)) return res.status(400).json({ error: 'Nom d\'utilisateur invalide.' });
  if (password.length < 8) return res.status(400).json({ error: 'Mot de passe trop court (min 8 caractères).' });

  const client = await pool.connect();
  try {
    // Check uniqueness — parameterized query (no SQL injection possible)
    const exists = await client.query('SELECT id FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    if (exists.rows.length > 0) return res.status(409).json({ error: 'Ce nom d\'utilisateur est déjà pris.' });

    const hash = await bcrypt.hash(password, 12); // cost 12 = ~300ms, very safe
    const result = await client.query(
      'INSERT INTO users (username, password_hash) VALUES ($1, $2) RETURNING id, username, created_at',
      [username.trim(), hash]
    );
    const user = result.rows[0];
    const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
    res.status(201).json({ token, username: user.username });
  } finally {
    client.release();
  }
});

// POST /api/auth/login
app.post('/api/auth/login', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Champs requis.' });

  const client = await pool.connect();
  try {
    const result = await client.query('SELECT id, username, password_hash FROM users WHERE LOWER(username) = LOWER($1)', [username]);
    const user = result.rows[0];
    // Always run bcrypt.compare even if user not found (prevent timing attacks)
    const fakeHash = '$2a$12$invalidhashfortimingprotection0000000000000000000000000';
    const ok = await bcrypt.compare(password, user ? user.password_hash : fakeHash);
    if (!user || !ok) return res.status(401).json({ error: 'Identifiants incorrects.' });

    const token = jwt.sign({ userId: user.id, username: user.username }, JWT_SECRET, { expiresIn: '7d' });
    res.json({ token, username: user.username });
  } finally {
    client.release();
  }
});

// ══════════════════════════════════════════════════════
// ROUTES — WATCHES (all protected)
// ══════════════════════════════════════════════════════

// GET /api/watches — list user's watches
app.get('/api/watches', authMiddleware, async (req, res) => {
  const { search, type, state, folder_id } = req.query;
  const client = await pool.connect();
  try {
    let query = `
      SELECT w.*, f.name AS folder_name, f.emoji AS folder_emoji
      FROM watches w
      LEFT JOIN folders f ON w.folder_id = f.id AND f.user_id = $1
      WHERE w.user_id = $1
    `;
    const params = [req.userId]; // Always filter by authenticated user's ID
    let i = 2;

    // Parameterized filters — safe from injection
    if (search) { query += ` AND (LOWER(w.name) LIKE $${i} OR LOWER(w.brand) LIKE $${i})`; params.push(`%${search.toLowerCase()}%`); i++; }
    if (type) { query += ` AND w.type = $${i}`; params.push(type); i++; }
    if (state) { query += ` AND w.state = $${i}`; params.push(state); i++; }
    if (folder_id) { query += ` AND w.folder_id = $${i}`; params.push(folder_id); i++; }

    query += ' ORDER BY w.created_at DESC';
    const result = await client.query(query, params);
    res.json(result.rows);
  } finally {
    client.release();
  }
});

// POST /api/watches — add watch
app.post('/api/watches', authMiddleware, async (req, res) => {
  const { name, brand, state, type, purchase_date, price, folder_id, note } = req.body;
  if (!name || !brand || !state || !type || !purchase_date) return res.status(400).json({ error: 'Champs obligatoires manquants.' });
  const validTypes = ['Automatique', 'Quartz', 'Remontage manuel'];
  if (!validTypes.includes(type)) return res.status(400).json({ error: 'Type invalide.' });

  const client = await pool.connect();
  try {
    // Verify folder belongs to user (ownership check)
    if (folder_id) {
      const fCheck = await client.query('SELECT id FROM folders WHERE id = $1 AND user_id = $2', [folder_id, req.userId]);
      if (fCheck.rows.length === 0) return res.status(403).json({ error: 'Dossier non autorisé.' });
    }
    const result = await client.query(
      `INSERT INTO watches (user_id, folder_id, name, brand, state, type, purchase_date, price, note)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
      [req.userId, folder_id || null, name.trim(), brand.trim(), state, type, purchase_date, price || null, note || null]
    );
    res.status(201).json(result.rows[0]);
  } finally {
    client.release();
  }
});

// PUT /api/watches/:id — update watch
app.put('/api/watches/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const { name, brand, state, type, purchase_date, price, folder_id, note } = req.body;
  const client = await pool.connect();
  try {
    // Verify ownership — user can only modify their own watches
    const own = await client.query('SELECT id FROM watches WHERE id = $1 AND user_id = $2', [id, req.userId]);
    if (own.rows.length === 0) return res.status(403).json({ error: 'Accès non autorisé.' });

    if (folder_id) {
      const fCheck = await client.query('SELECT id FROM folders WHERE id = $1 AND user_id = $2', [folder_id, req.userId]);
      if (fCheck.rows.length === 0) return res.status(403).json({ error: 'Dossier non autorisé.' });
    }
    const result = await client.query(
      `UPDATE watches SET name=$1, brand=$2, state=$3, type=$4, purchase_date=$5, price=$6,
       folder_id=$7, note=$8, updated_at=NOW() WHERE id=$9 AND user_id=$10 RETURNING *`,
      [name.trim(), brand.trim(), state, type, purchase_date, price||null, folder_id||null, note||null, id, req.userId]
    );
    res.json(result.rows[0]);
  } finally {
    client.release();
  }
});

// DELETE /api/watches/:id
app.delete('/api/watches/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const client = await pool.connect();
  try {
    const result = await client.query('DELETE FROM watches WHERE id=$1 AND user_id=$2 RETURNING image_path', [id, req.userId]);
    if (result.rows.length === 0) return res.status(403).json({ error: 'Accès non autorisé.' });
    // Delete image file if exists
    if (result.rows[0].image_path) {
      fs.unlink(path.join(__dirname, result.rows[0].image_path), () => {});
    }
    res.json({ message: 'Montre supprimée.' });
  } finally {
    client.release();
  }
});

// POST /api/watches/:id/image — upload image
app.post('/api/watches/:id/image', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const client = await pool.connect();
  try {
    const own = await client.query('SELECT id, image_path FROM watches WHERE id=$1 AND user_id=$2', [id, req.userId]);
    if (own.rows.length === 0) return res.status(403).json({ error: 'Accès non autorisé.' });

    upload.single('image')(req, res, async (err) => {
      if (err) return res.status(400).json({ error: err.message });
      if (!req.file) return res.status(400).json({ error: 'Fichier manquant.' });

      // Delete old image
      if (own.rows[0].image_path) fs.unlink(path.join(__dirname, own.rows[0].image_path), () => {});

      const relPath = path.join('uploads', req.userId, req.file.filename);
      await client.query('UPDATE watches SET image_path=$1, updated_at=NOW() WHERE id=$2 AND user_id=$3', [relPath, id, req.userId]);
      res.json({ image_url: '/' + relPath });
    });
  } finally {
    client.release();
  }
});

// ══════════════════════════════════════════════════════
// ROUTES — FOLDERS
// ══════════════════════════════════════════════════════

app.get('/api/folders', authMiddleware, async (req, res) => {
  const client = await pool.connect();
  try {
    const result = await client.query(
      `SELECT f.*, COUNT(w.id)::int AS watch_count
       FROM folders f LEFT JOIN watches w ON w.folder_id = f.id AND w.user_id = f.user_id
       WHERE f.user_id = $1 GROUP BY f.id ORDER BY f.created_at ASC`,
      [req.userId]
    );
    res.json(result.rows);
  } finally {
    client.release();
  }
});

app.post('/api/folders', authMiddleware, async (req, res) => {
  const { name, emoji } = req.body;
  if (!name) return res.status(400).json({ error: 'Nom requis.' });
  const client = await pool.connect();
  try {
    const result = await client.query(
      'INSERT INTO folders (user_id, name, emoji) VALUES ($1,$2,$3) RETURNING *',
      [req.userId, name.trim(), emoji || '📁']
    );
    res.status(201).json(result.rows[0]);
  } finally {
    client.release();
  }
});

app.put('/api/folders/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const { name, emoji } = req.body;
  const client = await pool.connect();
  try {
    const result = await client.query(
      'UPDATE folders SET name=$1, emoji=$2 WHERE id=$3 AND user_id=$4 RETURNING *',
      [name.trim(), emoji||'📁', id, req.userId]
    );
    if (result.rows.length === 0) return res.status(403).json({ error: 'Accès non autorisé.' });
    res.json(result.rows[0]);
  } finally {
    client.release();
  }
});

app.delete('/api/folders/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const client = await pool.connect();
  try {
    const result = await client.query('DELETE FROM folders WHERE id=$1 AND user_id=$2 RETURNING id', [id, req.userId]);
    if (result.rows.length === 0) return res.status(403).json({ error: 'Accès non autorisé.' });
    res.json({ message: 'Dossier supprimé.' });
  } finally {
    client.release();
  }
});

// ── Start ────────────────────────────────────────────────────────
initDB().then(() => {
  app.listen(PORT, () => console.log(`🚀 Serveur lancé sur http://localhost:${PORT}`));
}).catch(err => {
  console.error('❌ Erreur DB:', err);
  process.exit(1);
});
