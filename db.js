// db.js
// 1. Importer le driver mysql2 en version Promise
const mysql = require('mysql2/promise');

// 2. Créer un pool de connexions
const pool = mysql.createPool({
  host: 'localhost',
  user: 'root',
  password: '',          // vide par défaut avec XAMPP
  database: 'task_manager'
});

// 3. Exporter ce pool pour l'utiliser dans d'autres fichiers
module.exports = pool;