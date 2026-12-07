// authMiddleware.js (ou directement dans server.js)
// 1. Importer jsonwebtoken et la clé secrète
const jwt = require("jsonwebtoken");
const SECRET_KEY = "votre_clé_secrète_à_changer";
// 2. Définir le middleware
function authMiddleware(req, res, next) {
  // 2.1 Récupérer le token depuis l’en-tête Authorization: "Bearer <token>"
  const authHeader = req.headers.authorization;
  const token = authHeader && authHeader.split(" ")[1];
  // 2.2 Si pas de token, refuser l’accès
  if (!token) {
    return res.sendStatus(401); // Unauthorized
  }
  try {
    // 2.3 Vérifier et décoder le token
    const payload = jwt.verify(token, SECRET_KEY);

    // 2.4 Attacher les informations utilisateur à req.user
    req.user = { id: payload.userId, username: payload.username };

    // 2.5 Passer au middleware ou à la route suivante
    next();
  } catch (err) {
    // 2.6 Token invalide ou expiré
    res.sendStatus(401);
  }
}
module.exports = authMiddleware;
