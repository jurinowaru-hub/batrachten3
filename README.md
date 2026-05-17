# ⌚ HORLOGIA — Gestionnaire de Collection de Montres

Application web sécurisée et privée pour gérer votre collection de montres.
Chaque utilisateur a ses propres données, strictement isolées.

---

## 🚀 Démarrage rapide (version standalone)

**Option A — Sans serveur (localStorage)**
Ouvrez simplement `index.html` dans votre navigateur.
Toutes les données sont sauvegardées localement avec chiffrement bcrypt.

**Option B — Avec backend Node.js + PostgreSQL (recommandé pour production)**

### Prérequis
- Node.js 18+
- PostgreSQL 14+

### Installation

```bash
# 1. Cloner et installer
npm install

# 2. Configurer l'environnement
cp .env.example .env
# Éditez .env avec vos infos DB et un JWT_SECRET aléatoire

# 3. Créer la base de données PostgreSQL
psql -U postgres -c "CREATE DATABASE horlogia;"

# 4. Lancer le serveur (initialise automatiquement les tables)
npm start
# → http://localhost:3000
```

---

## 🔒 Sécurité — Ce qui est implémenté

| Menace | Protection |
|--------|-----------|
| Mots de passe | bcrypt cost 12 (~300ms de délai par tentative) |
| SQL Injection | Requêtes paramétrées pg ($1, $2, ...) uniquement |
| Accès non autorisé | JWT signé + vérification ownership sur chaque requête |
| Fuite de données | user_id filtré sur TOUTES les queries |
| Brute force | Rate limiting : 20 tentatives / 15 min (auth) |
| Headers HTTP | Helmet.js (X-Frame-Options, CSP, HSTS...) |
| CORS | Restreint à FRONTEND_URL uniquement |
| Timing attacks | bcrypt.compare toujours exécuté même si user inexistant |
| Fichiers uploadés | Validation extension + taille max 5MB |
| Uploads stockés | Dossier par userId, noms aléatoires |

---

## 📁 Structure du projet

```
horlogia/
├── index.html        ← Application standalone (localStorage)
├── server.js         ← Backend Express + PostgreSQL
├── package.json
├── .env.example      ← Template variables d'environnement
├── public/           ← Frontend pour la version serveur
│   └── index.html    ← (même fichier, adapté pour API calls)
└── uploads/          ← Images uploadées (créé automatiquement)
    └── {userId}/     ← Isolées par utilisateur
```

---

## 🛠 Stack technique

| Composant | Technologie |
|-----------|-------------|
| Frontend | HTML5 + CSS3 + Vanilla JS |
| Backend | Node.js + Express |
| Base de données | PostgreSQL |
| Auth | JWT (7 jours) + bcrypt |
| Upload | Multer |
| Sécurité | Helmet + express-rate-limit |

---

## 🔌 API — Endpoints

### Auth
```
POST /api/auth/register  { username, password }
POST /api/auth/login     { username, password }
```

### Montres (JWT requis : Authorization: Bearer <token>)
```
GET    /api/watches           ?search=&type=&state=&folder_id=
POST   /api/watches           { name, brand, state, type, purchase_date, price?, folder_id?, note? }
PUT    /api/watches/:id        { ... }
DELETE /api/watches/:id
POST   /api/watches/:id/image  multipart/form-data (field: image)
```

### Dossiers (JWT requis)
```
GET    /api/folders
POST   /api/folders           { name, emoji? }
PUT    /api/folders/:id        { name, emoji? }
DELETE /api/folders/:id
```

---

## 🌍 Déploiement en production

```bash
# Variables importantes à définir :
JWT_SECRET=<64 octets aléatoires>   # openssl rand -hex 64
DB_SSL=true
NODE_ENV=production
FRONTEND_URL=https://votre-domaine.com
```

### Recommandations supplémentaires en production
- Utiliser HTTPS (Let's Encrypt / Cloudflare)
- Sauvegardes PostgreSQL automatiques
- Reverse proxy Nginx devant Node.js
- Variables d'environnement via un secret manager (Vault, AWS Secrets, etc.)

---

## 📝 Fonctionnalités

- ✅ Inscription / connexion sécurisée
- ✅ Isolation stricte des données par utilisateur
- ✅ Ajouter, modifier, supprimer des montres
- ✅ Upload d'image par montre
- ✅ Types : Automatique, Quartz, Remontage manuel
- ✅ Dossiers personnalisés avec emoji
- ✅ Recherche par nom ou marque
- ✅ Filtres par type, état, dossier
- ✅ Statistiques de collection
- ✅ Interface sombre et luxueuse
- ✅ Responsive mobile/desktop
