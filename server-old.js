require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./database');
const { authenticateToken, authorizeRole } = require('./middleware/auth');

const app = express();
app.use(express.json());

const PORT = process.env.PORT || 3300;
const JWT_SECRET = process.env.JWT_SECRET;

// ======== REGISTRASI USER ========
app.post('/auth/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Username dan password wajib diisi' });

  bcrypt.hash(password, 10, (err, hashedPassword) => {
    if (err) return res.status(500).json({ error: err.message });

    const sql = 'INSERT INTO users (username, password, role) VALUES (?, ?, ?)';
    const params = [username.toLowerCase(), hashedPassword, 'user'];

    db.run(sql, params, function (err) {
      if (err) {
        if (err.message.includes('UNIQUE'))
          return res.status(409).json({ error: 'Username sudah terdaftar' });
        return res.status(500).json({ error: err.message });
      }
      res.status(201).json({ message: 'Registrasi berhasil', userId: this.lastID });
    });
  });
});

// ======== REGISTRASI ADMIN (khusus pengujian) ========
app.post('/auth/register-admin', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Username dan password wajib diisi' });

  bcrypt.hash(password, 10, (err, hashedPassword) => {
    if (err) return res.status(500).json({ error: err.message });

    const sql = 'INSERT INTO users (username, password, role) VALUES (?, ?, ?)';
    const params = [username.toLowerCase(), hashedPassword, 'admin'];

    db.run(sql, params, function (err) {
      if (err) {
        if (err.message.includes('UNIQUE'))
          return res.status(409).json({ error: 'Username admin sudah ada' });
        return res.status(500).json({ error: err.message });
      }
      res.status(201).json({ message: 'Admin berhasil dibuat', userId: this.lastID });
    });
  });
});

// ======== LOGIN USER ========
app.post('/auth/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password)
    return res.status(400).json({ error: 'Username dan password wajib diisi' });

  const sql = 'SELECT * FROM users WHERE username = ?';
  db.get(sql, [username.toLowerCase()], (err, user) => {
    if (err) return res.status(500).json({ error: err.message });
    if (!user) return res.status(401).json({ error: 'User tidak ditemukan' });

    bcrypt.compare(password, user.password, (err, isMatch) => {
      if (err) return res.status(500).json({ error: err.message });
      if (!isMatch) return res.status(401).json({ error: 'Password salah' });

      const payload = {
        user: { id: user.id, username: user.username, role: user.role }
      };

      jwt.sign(payload, JWT_SECRET, { expiresIn: '1h' }, (err, token) => {
        if (err) return res.status(500).json({ error: err.message });
        res.json({ message: 'Login berhasil', token });
      });
    });
  });
});

// ======== MOVIES ROUTES ========

// GET semua film (publik)
app.get('/movies', (req, res) => {
  db.all('SELECT * FROM movies', [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// POST film (harus login)
app.post('/movies', authenticateToken, (req, res) => {
  const { title, director, year } = req.body;
  const sql = 'INSERT INTO movies (title, director, year) VALUES (?, ?, ?)';
  db.run(sql, [title, director, year], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.status(201).json({ id: this.lastID, title, director, year });
  });
});

// PUT film (admin only)
app.put('/movies/:id', [authenticateToken, authorizeRole('admin')], (req, res) => {
  const { title, director, year } = req.body;
  const sql = 'UPDATE movies SET title=?, director=?, year=? WHERE id=?';
  db.run(sql, [title, director, year, req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'Film berhasil diperbarui' });
  });
});

// DELETE film (admin only)
app.delete('/movies/:id', [authenticateToken, authorizeRole('admin')], (req, res) => {
  const sql = 'DELETE FROM movies WHERE id=?';
  db.run(sql, [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'Film berhasil dihapus' });
  });
});

// ======== DIRECTORS ROUTES ========

// GET semua sutradara (publik)
app.get('/directors', (req, res) => {
  db.all('SELECT * FROM directors', [], (err, rows) => {
    if (err) return res.status(500).json({ error: err.message });
    res.json(rows);
  });
});

// POST sutradara (harus login)
app.post('/directors', authenticateToken, (req, res) => {
  const { name, birthYear } = req.body;
  const sql = 'INSERT INTO directors (name, birthYear) VALUES (?, ?)';
  db.run(sql, [name, birthYear], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.status(201).json({ id: this.lastID, name, birthYear });
  });
});

// PUT sutradara (admin only)
app.put('/directors/:id', [authenticateToken, authorizeRole('admin')], (req, res) => {
  const { name, birthYear } = req.body;
  const sql = 'UPDATE directors SET name=?, birthYear=? WHERE id=?';
  db.run(sql, [name, birthYear, req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'Data sutradara berhasil diperbarui' });
  });
});

// DELETE sutradara (admin only)
app.delete('/directors/:id', [authenticateToken, authorizeRole('admin')], (req, res) => {
  const sql = 'DELETE FROM directors WHERE id=?';
  db.run(sql, [req.params.id], function (err) {
    if (err) return res.status(500).json({ error: err.message });
    res.json({ message: 'Data sutradara berhasil dihapus' });
  });
});

// ======== START SERVER ========
app.listen(PORT, () => {
  console.log(`Server berjalan di http://localhost:${PORT}`);
});
