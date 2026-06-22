const mysql = require('mysql2');
const bcrypt = require('bcrypt');

const db = mysql.createConnection({
    host: 'localhost',
    user: 'root',
    password: '123456',
    database: 'presence'
});

async function fixPasswords() {
    try {
        // Mettre à jour admin
        const adminHash = await bcrypt.hash('admin123', 10);
        await db.promise().query('UPDATE users SET password = ? WHERE email = ?', [adminHash, 'admin@presence.com']);
        
        // Mettre à jour professeur
        const profHash = await bcrypt.hash('enseignant123', 10);
        await db.promise().query('UPDATE users SET password = ? WHERE email = ?', [profHash, 'prof@presence.com']);
        
        console.log('✅ Mots de passe mis à jour !');
        console.log('🔐 admin@presence.com / admin123');
        console.log('🔐 prof@presence.com / enseignant123');
        
        process.exit();
    } catch (error) {
        console.error('Erreur:', error);
        process.exit();
    }
}

fixPasswords();