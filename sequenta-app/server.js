const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Database = require('better-sqlite3');
const bcrypt = require('bcrypt');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

// Initialize Express app
const app = express();
const server = http.createServer(app);
const io = new Server(server);

// Middleware
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// Initialize Database
const db = new Database('sequenta.db');

// Create tables
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
  id TEXT PRIMARY KEY,
  username TEXT UNIQUE NOT NULL,
  password TEXT NOT NULL,
  avatar_sprite TEXT DEFAULT 'default',
  aura_color TEXT DEFAULT '#00ffff',
  avatar_x REAL DEFAULT 500,
  avatar_y REAL DEFAULT 20,
  material_preference TEXT DEFAULT 'matte',
  created_at DATETIME DEFAULT CURRENT_TIMESTAMP
);
  
  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
  );
`);

// Track online users: { id: { id, username, visitorId, avatarSprite, auraColor, x, y } }
const onlineUsers = {};
// Track visitorId to socket id (to kick duplicates)
const userSockets = {};

// ============ AUTH ROUTES ============

// Sign up
app.post('/api/signup', async (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }
  
  if (username.length < 3 || username.length > 20) {
    return res.status(400).json({ error: 'Username must be 3-20 characters' });
  }
  
  if (password.length < 6) {
    return res.status(400).json({ error: 'Password must be at least 6 characters' });
  }
  
  try {
    const hashedPassword = await bcrypt.hash(password, 10);
    const userId = uuidv4();
    
    const stmt = db.prepare('INSERT INTO users (id, username, password) VALUES (?, ?, ?)');
    stmt.run(userId, username.toLowerCase(), hashedPassword);
    
    // Create session
    const token = uuidv4();
    const sessionStmt = db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)');
    sessionStmt.run(token, userId);
    
    res.json({ 
  success: true, 
  token,
  user: { id: userId, username: username.toLowerCase(), avatarSprite: 'default', auraColor: '#00ffff', avatarX: 1500, avatarY: 20, materialPreference: 'matte' }
});
  } catch (err) {
    if (err.message.includes('UNIQUE constraint')) {
      return res.status(400).json({ error: 'Username already taken' });
    }
    res.status(500).json({ error: 'Server error' });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  
  if (!username || !password) {
    return res.status(400).json({ error: 'Username and password required' });
  }
  
  try {
    const stmt = db.prepare('SELECT * FROM users WHERE username = ?');
    const user = stmt.get(username.toLowerCase());
    
    if (!user) {
      return res.status(400).json({ error: 'Invalid username or password' });
    }
    
    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
      return res.status(400).json({ error: 'Invalid username or password' });
    }
    
    // Remove old sessions for this user
const deleteOldSessions = db.prepare('DELETE FROM sessions WHERE user_id = ?');
deleteOldSessions.run(user.id);

// Create new session
const token = uuidv4();
const sessionStmt = db.prepare('INSERT INTO sessions (token, user_id) VALUES (?, ?)');
sessionStmt.run(token, user.id);
    
    res.json({ 
  success: true, 
  token,
  user: { 
    id: user.id, 
    username: user.username, 
    avatarSprite: user.avatar_sprite, 
    auraColor: user.aura_color,
    avatarX: user.avatar_x,
    avatarY: user.avatar_y,
    materialPreference: user.material_preference
  }
});
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// Verify token & get user
app.get('/api/me', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }
  
  const stmt = db.prepare(`
    SELECT users.* FROM users 
    JOIN sessions ON users.id = sessions.user_id 
    WHERE sessions.token = ?
  `);
  const user = stmt.get(token);
  
  if (!user) {
    return res.status(401).json({ error: 'Invalid token' });
  }
  
  res.json({ 
  user: { 
    id: user.id, 
    username: user.username, 
    avatarSprite: user.avatar_sprite, 
    auraColor: user.aura_color,
    avatarX: user.avatar_x,
    avatarY: user.avatar_y,
    materialPreference: user.material_preference
  }
});
});

// Update avatar
app.post('/api/avatar', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  const { avatarSprite, auraColor } = req.body;
  
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }
  
  const sessionStmt = db.prepare('SELECT user_id FROM sessions WHERE token = ?');
  const session = sessionStmt.get(token);
  
  if (!session) {
    return res.status(401).json({ error: 'Invalid token' });
  }
  
  const updateStmt = db.prepare('UPDATE users SET avatar_sprite = ?, aura_color = ? WHERE id = ?');
  updateStmt.run(avatarSprite || 'default', auraColor || '#00ffff', session.user_id);
  
  res.json({ success: true });
});

// Save preferences
app.post('/api/save', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  const { avatarX, avatarY, materialPreference, auraColor } = req.body;
  
  if (!token) {
    return res.status(401).json({ error: 'No token provided' });
  }
  
  const sessionStmt = db.prepare('SELECT user_id FROM sessions WHERE token = ?');
  const session = sessionStmt.get(token);
  
  if (!session) {
    return res.status(401).json({ error: 'Invalid token' });
  }
  
  const updateStmt = db.prepare('UPDATE users SET avatar_x = ?, avatar_y = ?, material_preference = ?, aura_color = ? WHERE id = ?');
updateStmt.run(avatarX, avatarY, materialPreference, auraColor, session.user_id);
  
  res.json({ success: true });
});

// Logout
app.post('/api/logout', (req, res) => {
  const token = req.headers.authorization?.replace('Bearer ', '');
  
  if (token) {
    const stmt = db.prepare('DELETE FROM sessions WHERE token = ?');
    stmt.run(token);
  }
  
  res.json({ success: true });
});

// ============ SOCKET.IO (Real-time) ============

io.on('connection', (socket) => {
  console.log('User connected:', socket.id);
  
// Send current users to spectators (not logged in yet)
socket.on('getUsers', () => {
  socket.emit('users', Object.values(onlineUsers));
});

  // User joins with their info
  socket.on('join', (userData) => {
  const visitorId = userData.visitorId;
  
  // Kick old socket if same user logs in again
if (visitorId && userSockets[visitorId]) {
  const oldSocketId = userSockets[visitorId];
  if (oldSocketId !== socket.id && onlineUsers[oldSocketId]) {
    // Tell old client they're kicked
    io.to(oldSocketId).emit('kicked');
    // Remove old avatar
    delete onlineUsers[oldSocketId];
    io.emit('userLeft', oldSocketId);
  }
}
  
  // Track this socket for this user
  if (visitorId) {
    userSockets[visitorId] = socket.id;
  }
  
  onlineUsers[socket.id] = {
    id: socket.id,
    username: userData.username || 'Guest',
    visitorId: visitorId,
    avatarSprite: userData.avatarSprite || 'default',
    auraColor: userData.auraColor || '#00ffff',
    x: userData.x || 500,
    y: 20
  };
  
  // Send current users to new user
  socket.emit('users', Object.values(onlineUsers));
  
  // Notify others
  socket.broadcast.emit('userJoined', onlineUsers[socket.id]);
});
  
  // User moves
  socket.on('move', (position) => {
    if (onlineUsers[socket.id]) {
      onlineUsers[socket.id].x = position.x;
      onlineUsers[socket.id].y = position.y;
      
      // Broadcast to others
      socket.broadcast.emit('userMoved', {
  id: socket.id,
  x: position.x,
  y: position.y,
  flipped: position.flipped,
  walking: position.walking
});
    }
  });
  
  // User disconnects
  socket.on('disconnect', () => {
  console.log('User disconnected:', socket.id);
  const user = onlineUsers[socket.id];
  if (user && user.visitorId) {
    delete userSockets[user.visitorId];
  }
  delete onlineUsers[socket.id];
  io.emit('userLeft', socket.id);
});
});

// ============ START SERVER ============

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => {
  console.log(`Sequenta server running at http://localhost:${PORT}`);
});
