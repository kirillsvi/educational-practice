const express = require('express');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();
const session = require('express-session');

const app = express();
const PORT = 3000;

app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use(session({
    secret: 'your-secret-key-change-this',
    resave: false,
    saveUninitialized: false,
    cookie: { 
        maxAge: 24 * 60 * 60 * 1000,
        httpOnly: true
    }
}));

const db = new sqlite3.Database('users.db');

db.serialize(() => {
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        email TEXT UNIQUE NOT NULL,
        password TEXT NOT NULL,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);
});

app.post('/api/register', async (req, res) => {
    const { username, email, password } = req.body;
    
    if (!username || !email || !password) {
        return res.status(400).json({ 
            success: false, 
            message: 'Все поля обязательны для заполнения' 
        });
    }
    
    if (username.length < 3 || username.length > 20) {
        return res.status(400).json({ 
            success: false, 
            message: 'Логин должен быть от 3 до 20 символов' 
        });
    }
    
    if (!/^[a-zA-Z0-9_]+$/.test(username)) {
        return res.status(400).json({ 
            success: false, 
            message: 'Логин может содержать только буквы, цифры и _' 
        });
    }
    
    const emailRegex = /^[^\s@]+@([^\s@]+\.)+[^\s@]+$/;
    if (!emailRegex.test(email)) {
        return res.status(400).json({ 
            success: false, 
            message: 'Введите корректный email' 
        });
    }
    
    // Новые критерии пароля: минимум 8 символов, заглавная, строчная, цифра, спецсимвол
    const passwordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[A-Za-z\d!@#$%^&*]{8,}$/;
    if (!passwordRegex.test(password)) {
        return res.status(400).json({ 
            success: false, 
            message: 'Пароль должен содержать минимум 8 символов, заглавную и строчную буквы, цифру и спецсимвол (!@#$%^&*)' 
        });
    }
    
    try {
        const hashedPassword = await bcrypt.hash(password, 10);
        
        db.run(
            'INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
            [username, email, hashedPassword],
            function(err) {
                if (err) {
                    if (err.message.includes('UNIQUE')) {
                        res.status(400).json({ 
                            success: false, 
                            message: 'Пользователь с таким логином или email уже существует' 
                        });
                    } else {
                        res.status(500).json({ 
                            success: false, 
                            message: 'Ошибка сервера' 
                        });
                    }
                } else {
                    res.json({ 
                        success: true, 
                        message: 'Регистрация успешна! Теперь вы можете войти.',
                        userId: this.lastID
                    });
                }
            }
        );
    } catch (error) {
        res.status(500).json({ 
            success: false, 
            message: 'Ошибка при регистрации' 
        });
    }
});

app.post('/api/login', (req, res) => {
    const { username, password } = req.body;
    
    if (!username || !password) {
        return res.status(400).json({ 
            success: false, 
            message: 'Введите логин и пароль' 
        });
    }
    
    db.get(
        'SELECT * FROM users WHERE username = ? OR email = ?',
        [username, username],
        async (err, user) => {
            if (err) {
                return res.status(500).json({ 
                    success: false, 
                    message: 'Ошибка сервера' 
                });
            }
            
            if (!user) {
                return res.status(401).json({ 
                    success: false, 
                    message: 'Неверный логин или пароль' 
                });
            }
            
            const isValid = await bcrypt.compare(password, user.password);
            
            if (!isValid) {
                return res.status(401).json({ 
                    success: false, 
                    message: 'Неверный логин или пароль' 
                });
            }
            
            req.session.userId = user.id;
            req.session.username = user.username;
            
            res.json({ 
                success: true, 
                message: 'Вход выполнен успешно!',
                user: {
                    id: user.id,
                    username: user.username,
                    email: user.email
                }
            });
        }
    );
});

app.get('/api/check-auth', (req, res) => {
    if (req.session.userId) {
        res.json({ 
            authenticated: true, 
            user: {
                id: req.session.userId,
                username: req.session.username
            }
        });
    } else {
        res.json({ authenticated: false });
    }
});

app.get('/api/user', (req, res) => {
    if (!req.session.userId) {
        return res.status(401).json({ 
            success: false, 
            message: 'Не авторизован' 
        });
    }
    
    db.get(
        'SELECT id, username, email, created_at FROM users WHERE id = ?',
        [req.session.userId],
        (err, user) => {
            if (err || !user) {
                return res.status(404).json({ 
                    success: false, 
                    message: 'Пользователь не найден' 
                });
            }
            res.json({ success: true, user });
        }
    );
});

app.post('/api/logout', (req, res) => {
    req.session.destroy((err) => {
        if (err) {
            return res.status(500).json({ 
                success: false, 
                message: 'Ошибка при выходе' 
            });
        }
        res.json({ success: true, message: 'Выход выполнен' });
    });
});

app.listen(PORT, () => {
    console.log(`Сервер запущен на http://localhost:${PORT}`);
    console.log(`- Регистрация: http://localhost:${PORT}/register.html`);
    console.log(`- Вход: http://localhost:${PORT}/login.html`);
    console.log(`- Профиль: http://localhost:${PORT}/dashboard.html`);
});