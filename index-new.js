import express from 'express';
import session from 'express-session';
import helmet from 'helmet';
import rateLimit from 'express-rate-limit';
import multer from 'multer';
import bcrypt from 'bcryptjs';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import crypto from 'crypto';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3001;
const DATA_DIR = path.join(__dirname, 'data');
const UPLOAD_DIR = path.join(__dirname, 'uploads');
const DB_FILE = path.join(DATA_DIR, 'db.json');
fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });
if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ users: [], products: [] }, null, 2));

const readDb = () => JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
const writeDb = (db) => fs.writeFileSync(DB_FILE, JSON.stringify(db, null, 2));
const clean = (s) => String(s ?? '').trim();
const publicUser = ({ passwordHash, ...u }) => u;

app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(express.json({ limit: '1mb' }));
app.use('/uploads', express.static(UPLOAD_DIR));
app.use(session({
  name: 'afri.sid',
  secret: process.env.SESSION_SECRET || 'development-only-change-this-secret-before-deployment',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 7 * 86400000 }
}));
app.use('/api', rateLimit({ windowMs: 15 * 60 * 1000, limit: 250, standardHeaders: 'draft-7', legacyHeaders: false }));

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOAD_DIR),
  filename: (_req, file, cb) => cb(null, `${Date.now()}-${crypto.randomBytes(5).toString('hex')}${path.extname(file.originalname).toLowerCase()}`)
});
const upload = multer({ storage, limits: { fileSize: 5 * 1024 * 1024 }, fileFilter: (_req, file, cb) => {
  cb(null, ['image/jpeg', 'image/png', 'image/webp'].includes(file.mimetype));
}});
const requireAuth = (req, res, next) => req.session.user ? next() : res.status(401).json({ error: 'Connectez-vous pour continuer.' });
const requireAdmin = (req, res, next) => req.session.user?.role === 'admin' ? next() : res.status(403).json({ error: 'Accès administrateur réservé.' });

async function seedAdmin() {
  const email = clean(process.env.ADMIN_EMAIL || 'admin@afrishop.ci').toLowerCase();
  const password = process.env.ADMIN_PASSWORD || 'ChangeMoi123!';
  const db = readDb();
  if (!db.users.some(u => u.email === email)) {
    db.users.push({ id: crypto.randomUUID(), name: 'Administrateur AFRI SHOP', email, phone: '', passwordHash: await bcrypt.hash(password, 12), role: 'admin', status: 'active', createdAt: new Date().toISOString() });
    writeDb(db);
    console.log(`Compte administrateur initial créé : ${email}. Changez le mot de passe dans .env avant toute mise en ligne.`);
  }
}
await seedAdmin();

app.get('/api/config', (_req, res) => res.json({ fee: Number(process.env.REGISTRATION_FEE || 500), waveNumber: process.env.WAVE_NUMBER || '+225 0142371072' }));
app.get('/api/me', (req, res) => res.json({ user: req.session.user || null }));
app.post('/api/register', async (req, res) => {
  const name = clean(req.body.name), email = clean(req.body.email).toLowerCase(), phone = clean(req.body.phone), password = String(req.body.password || '');
  if (!name || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !phone || password.length < 8) return res.status(400).json({ error: 'Vérifiez les champs. Le mot de passe doit contenir au moins 8 caractères.' });
  const db = readDb();
  if (db.users.some(u => u.email === email)) return res.status(409).json({ error: 'Cette adresse e-mail est déjà utilisée.' });
  const user = { id: crypto.randomUUID(), name, email, phone, passwordHash: await bcrypt.hash(password, 12), role: 'seller', status: 'pending_payment', createdAt: new Date().toISOString(), paymentReference: '', paymentProof: '' };
  db.users.push(user); writeDb(db);
  req.session.user = publicUser(user);
  res.status(201).json({ user: req.session.user, message: 'Compte créé. Effectuez le paiement puis envoyez la référence et le justificatif.' });
});
app.post('/api/login', async (req, res) => {
  const email = clean(req.body.email).toLowerCase(), password = String(req.body.password || '');
  const user = readDb().users.find(u => u.email === email);
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ error: 'E-mail ou mot de passe incorrect.' });
  req.session.user = publicUser(user); res.json({ user: req.session.user });
});
app.post('/api/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));
app.post('/api/payment-proof', requireAuth, upload.single('proof'), (req, res) => {
  const reference = clean(req.body.reference);
  if (!reference || !req.file) return res.status(400).json({ error: 'Ajoutez la référence Wave et une image du reçu.' });
  const db = readDb(), user = db.users.find(u => u.id === req.session.user.id);
  if (!user || user.role !== 'seller') return res.status(403).json({ error: 'Action réservée aux vendeurs.' });
  user.paymentReference = reference; user.paymentProof = `/uploads/${req.file.filename}`; user.status = 'payment_review'; writeDb(db);
  req.session.user = publicUser(user);
  res.json({ user: req.session.user, message: 'Justificatif envoyé. Votre compte sera activé après vérification manuelle du paiement.' });
});
app.get('/api/products', (_req, res) => {
  const db = readDb();
  res.json(db.products.filter(p => p.status === 'published').map(p => { const seller = db.users.find(u => u.id === p.sellerId); return { ...p, seller: seller?.name || 'Vendeur', phone: seller?.phone || '' }; }));
});
app.post('/api/products', requireAuth, upload.single('photo'), (req, res) => {
  if (req.session.user.role !== 'seller' || req.session.user.status !== 'active') return res.status(403).json({ error: 'Votre boutique doit être activée avant de publier.' });
  const name = clean(req.body.name), description = clean(req.body.description), price = Number(req.body.price), category = clean(req.body.category) || 'Autres';
  if (!name || !description || !Number.isFinite(price) || price <= 0 || !req.file) return res.status(400).json({ error: 'Ajoutez un nom, une description, un prix valide et une photo.' });
  const db = readDb(), product = { id: crypto.randomUUID(), sellerId: req.session.user.id, name, description, price, category, photo: `/uploads/${req.file.filename}`, status: 'published', createdAt: new Date().toISOString() };
  db.products.unshift(product); writeDb(db); res.status(201).json(product);
});
app.delete('/api/products/:id', requireAuth, (req, res) => {
  const db = readDb(), p = db.products.find(x => x.id === req.params.id);
  if (!p) return res.status(404).json({ error: 'Article introuvable.' });
  if (req.session.user.role !== 'admin' && p.sellerId !== req.session.user.id) return res.status(403).json({ error: 'Action non autorisée.' });
  db.products = db.products.filter(x => x.id !== p.id); writeDb(db); res.json({ ok: true });
});
app.get('/api/admin/sellers', requireAuth, requireAdmin, (_req, res) => res.json(readDb().users.filter(u => u.role === 'seller').map(publicUser)));
app.post('/api/admin/sellers/:id/activate', requireAuth, requireAdmin, (req, res) => {
  const db = readDb(), u = db.users.find(x => x.id === req.params.id && x.role === 'seller');
  if (!u) return res.status(404).json({ error: 'Vendeur introuvable.' });
  u.status = 'active'; writeDb(db); res.json({ ok: true });
});
app.post('/api/admin/sellers/:id/reject', requireAuth, requireAdmin, (req, res) => {
  const db = readDb(), u = db.users.find(x => x.id === req.params.id && x.role === 'seller');
  if (!u) return res.status(404).json({ error: 'Vendeur introuvable.' });
  u.status = 'rejected'; writeDb(db); res.json({ ok: true });
});
app.use((err, _req, res, _next) => { console.error(err); res.status(400).json({ error: 'Fichier refusé ou erreur de requête. Utilisez une image JPG, PNG ou WEBP de 5 Mo maximum.' }); });
app.listen(PORT, () => console.log(`AFRI SHOP API démarrée sur http://localhost:${PORT}`));

const FRONTEND_DIR = path.resolve(__dirname, '../dist');
app.use(express.static(FRONTEND_DIR));
app.get('*', (req, res, next) => { if (req.path.startsWith('/api/') || req.path.startsWith('/uploads/')) return next(); res.sendFile(path.join(FRONTEND_DIR, 'index.html')); });
