// server.js
// 1. Importer Express et le pool MySQL
const express = require('express');
const db = require('./db');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const authMiddleware = require('./authMiddleware');

const SECRET_KEY = 'votre_clé_secrète_à_changer';

// 2. Créer une instance d'application
const app = express();
app.use(express.json()); 
const pool = db;         

// 3. Tester la connexion à la base de données
(async () => {
  try {
    const connection = await db.getConnection();
    console.log('Connexion à MySQL établie avec succès');
    connection.release();
  } catch (err) {
    console.error('Erreur de connexion à la base MySQL :', err.message);
    process.exit(1);
  }
})();

// 4. Définir les routes
// Route de base
app.get('/', (req, res) => {
  res.send('Welcome to Task Manager API');
});


// POST /signup : créer un compte
app.post('/signup', async (req, res) => {
  const { username, password } = req.body;

  if (
    typeof username !== 'string' || username.trim() === '' ||
    typeof password !== 'string' || password.length < 6
  ) {
    return res.status(400).json({ error: 'Username non vide requis, mot de passe d’au moins 6 caractères.' });
  }

  try {
    const hash = await bcrypt.hash(password, 10); // 10 = coût du hachage
    const [result] = await pool.query(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)',
      [username, hash]
    );
    res.status(201).json({ id: result.insertId, username });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Username déjà utilisé.' });
    }
    res.status(500).json({ error: err.message });
  }
});

// POST /login : se connecter et recevoir un JWT
app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Username et mot de passe requis.' });
  }

  try {
    const [rows] = await pool.query(
      'SELECT id, password_hash FROM users WHERE username = ?',
      [username]
    );
    if (rows.length === 0) {
      return res.status(401).json({ error: 'Identifiants invalides.' });
    }

    const { id, password_hash } = rows[0];
    const valid = await bcrypt.compare(password, password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Identifiants invalides.' });
    }

    const token = jwt.sign({ userId: id, username }, SECRET_KEY, { expiresIn: '1h' });
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Toutes les routes qui commencent par /tasks exigent un token
app.use('/tasks', authMiddleware);

// POST /tasks : créer une tâche
app.post('/tasks', async (req, res) => {
  const { title, description } = req.body;

  // 400 si title absent ou vide
  if (typeof title !== 'string' || title.trim() === '') {
    return res.status(400).json({ error: 'Le champ "title" est requis et doit être une chaîne non vide.' });
  }

  try {
    const [result] = await pool.query(
      'INSERT INTO tasks (title, description) VALUES (?, ?)',
      [title, description || null]
    );
    res.status(201).json({
      id: result.insertId,
      title,
      description: description || null,
      status: 'todo'
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /tasks : lister toutes les tâches
app.get('/tasks', async (req, res) => {
  try {
    const [rows] = await pool.query('SELECT * FROM tasks');
    res.json(rows);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /tasks/:id : une seule tâche
app.get('/tasks/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const [rows] = await pool.query('SELECT * FROM tasks WHERE id = ?', [id]);
    if (rows.length === 0) {
      return res.status(404).json({ error: 'Tâche non trouvée.' });
    }
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /signup : créer un compte
app.post('/signup', async (req, res) => {
  const { username, password } = req.body;

  // Validation basique
  if (
    typeof username !== 'string' || username.trim() === '' ||
    typeof password !== 'string' || password.length < 6
  ) {
    return res.status(400).json({ error: 'Username non vide requis, mot de passe d’au moins 6 caractères.' });
  }

  try {
    // 1. Hacher le mot de passe
    const hash = await bcrypt.hash(password, 10);

    // Enregistrer l'utilisateur
    const [result] = await pool.query(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)',
      [username, hash]
    );

    // 3. Renvoyer un succès
    res.status(201).json({ id: result.insertId, username });
  } catch (err) {
    // 4. Gérer l'erreur d'unicité
    if (err.code === 'ER_DUP_ENTRY') {
      return res.status(409).json({ error: 'Username déjà utilisé.' });
    }
    res.status(500).json({ error: err.message });
  }
});

app.post('/login', async (req, res) => {
  const { username, password } = req.body;

  // Validation basique
  if (typeof username !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Username et mot de passe requis.' });
  }

  try {
    // 1. Récupérer l'utilisateur
    const [rows] = await pool.query(
      'SELECT id, password_hash FROM users WHERE username = ?',
      [username]
    );
    if (rows.length === 0) {
      return res.status(401).json({ error: 'Identifiants invalides.' });
    }

    // 2. Vérifier le mot de passe
    const { id, password_hash } = rows[0];
    const valid = await bcrypt.compare(password, password_hash);
    if (!valid) {
      return res.status(401).json({ error: 'Identifiants invalides.' });
    }

    // 3. Générer un token JWT
    const token = jwt.sign({ userId: id, username }, SECRET_KEY, { expiresIn: '1h' });

    // 4. Renvoyer le token
    res.json({ token });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// PUT /tasks/:id : modifier une tâche
app.put('/tasks/:id', async (req, res) => {
  const { id } = req.params;
  const { title, description, status } = req.body;

  // 400 si le contenu envoyé est invalide
  const validStatuses = ['todo', 'in_progress', 'done'];
  if (
    typeof title !== 'string' || title.trim() === '' ||
    (description !== undefined && typeof description !== 'string') ||
    (status !== undefined && !validStatuses.includes(status))
  ) {
    return res.status(400).json({
      error: 'Payload invalide : "title" non vide requis, "description" facultatif (string), ' +
             '"status" facultatif parmi ' + validStatuses.join(', ')
    });
  }

  try {
    const [result] = await pool.query(
      'UPDATE tasks SET title = ?, description = ?, status = ? WHERE id = ?',
      [title, description ?? null, status ?? 'todo', id]
    );
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Tâche non trouvée.' });
    }
    // Relire la tâche pour renvoyer sa version à jour
    const [rows] = await pool.query('SELECT * FROM tasks WHERE id = ?', [id]);
    res.json(rows[0]);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// DELETE /tasks/:id : supprimer une tâche
app.delete('/tasks/:id', async (req, res) => {
  try {
    const { id } = req.params;
    const [result] = await pool.query('DELETE FROM tasks WHERE id = ?', [id]);
    if (result.affectedRows === 0) {
      return res.status(404).json({ error: 'Tâche non trouvée.' });
    }
    res.sendStatus(204);
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// 5. Configurer un port d'écoute
const port = 3000;

// 6. Démarrer le serveur
app.listen(port, () => {
  console.log(`Serveur Express démarré sur le port ${port}`);
});