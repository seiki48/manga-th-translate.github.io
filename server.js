const express = require('express');
const bodyParser = require('body-parser');
const fs = require('fs');
const nodemailer = require('nodemailer');
const crypto = require('crypto'); // ใช้เข้ารหัส Password
const app = express();
const PORT = 5000;

app.use(express.static('public'));
app.use(bodyParser.json({ limit: '50mb' }));

// --- 📧 ตั้งค่า Email ของคุณ (สำหรับส่ง OTP) ---
const MY_EMAIL = 'markfour2548@gmail.com'; // ⚠️ แก้เป็นอีเมลจริง
const MAIL_PASS = 'gtirkxzvrkxagkxy'; // ⚠️ แก้เป็น App Password
const transporter = nodemailer.createTransport({
    service: 'gmail',
    auth: { user: MY_EMAIL, pass: MAIL_PASS },
    tls: { rejectUnauthorized: false }
});

// --- Database Setup ---
const DB_PATH = 'public/db.json';
const verifyCache = {}; // เก็บ OTP ชั่วคราว (Email -> Code)

function readDB() {
    if (!fs.existsSync(DB_PATH)) return { posts: [], users: [], comments: [], user_actions: [] };
    try { 
        const data = JSON.parse(fs.readFileSync(DB_PATH));
        // Migration: ถ้าเป็นอาเรย์เก่า ให้แปลงเป็นโครงสร้างใหม่
        if (Array.isArray(data)) return { posts: data, users: [], comments: [], user_actions: [] };
        if (!data.users) data.users = [];
        return data;
    } catch(e) { return { posts: [], users: [], comments: [], user_actions: [] }; }
}

function writeDB(data) {
    fs.writeFileSync(DB_PATH, JSON.stringify(data, null, 2));
}

// Helper: Hash Password
const hash = (pass) => crypto.createHash('sha256').update(pass).digest('hex');

// --- 🔐 Auth APIs (User System) ---

// 1. Register (ส่ง OTP ยืนยัน)
app.post('/api/auth/register', (req, res) => {
    const { name, email, password } = req.body;
    const db = readDB();
    
    if (db.users.find(u => u.email === email)) return res.json({ success: false, message: 'อีเมลนี้ถูกใช้แล้ว' });

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    verifyCache[email] = { 
        otp, 
        tempUser: { id: 'u_' + Date.now(), name, email, password: hash(password), role: 'user', joined: new Date() },
        expires: Date.now() + 300000 // 5 นาที
    };

    console.log(`OTP for ${email}: ${otp}`); // Debug

    transporter.sendMail({
        from: 'Manga Hub', to: email, subject: 'ยืนยันการสมัครสมาชิก',
        text: `รหัสยืนยันของคุณคือ: ${otp}`
    }, (err) => {
        if(err) return res.json({ success: false, message: 'ส่งเมลไม่สำเร็จ' });
        res.json({ success: true, message: 'ส่ง OTP แล้ว' });
    });
});

// 2. Verify OTP & Create User
app.post('/api/auth/verify', (req, res) => {
    const { email, otp } = req.body;
    const cache = verifyCache[email];

    if (!cache) return res.json({ success: false, message: 'หมดเวลาหรือข้อมูลผิด' });
    if (cache.otp !== otp) return res.json({ success: false, message: 'รหัสผิด' });

    const db = readDB();
    db.users.push(cache.tempUser);
    writeDB(db);
    delete verifyCache[email];

    res.json({ success: true, user: { name: cache.tempUser.name, id: cache.tempUser.id } });
});

// 3. Login (Email + Password)
app.post('/api/auth/login', (req, res) => {
    const { email, password } = req.body;
    const db = readDB();
    const user = db.users.find(u => u.email === email && u.password === hash(password));

    if (user) {
        res.json({ success: true, user: { name: user.name, id: user.id, email: user.email } });
    } else {
        res.json({ success: false, message: 'อีเมลหรือรหัสผ่านไม่ถูกต้อง' });
    }
});

// 4. Forgot Password
app.post('/api/auth/forgot', (req, res) => {
    const { email } = req.body;
    const db = readDB();
    if (!db.users.find(u => u.email === email)) return res.json({ success: false, message: 'ไม่พบอีเมลนี้' });

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    verifyCache[email] = { otp, mode: 'reset', expires: Date.now() + 300000 };
    
    console.log(`Reset OTP for ${email}: ${otp}`);

    transporter.sendMail({
        from: 'Manga Hub', to: email, subject: 'รีเซ็ตรหัสผ่าน',
        text: `รหัสรีเซ็ตของคุณคือ: ${otp}`
    }, () => res.json({ success: true }));
});

// 5. Reset Password
app.post('/api/auth/reset', (req, res) => {
    const { email, otp, newPassword } = req.body;
    const cache = verifyCache[email];

    if (!cache || cache.mode !== 'reset' || cache.otp !== otp) return res.json({ success: false, message: 'รหัสผิดหรือหมดอายุ' });

    const db = readDB();
    const idx = db.users.findIndex(u => u.email === email);
    if (idx !== -1) {
        db.users[idx].password = hash(newPassword);
        writeDB(db);
        delete verifyCache[email];
        res.json({ success: true });
    } else {
        res.json({ success: false, message: 'ไม่พบผู้ใช้' });
    }
});

// --- ⚙️ Admin OTP (สำหรับหน้า admin.html) ---
let adminOTP = { code: null, expires: 0 };
app.post('/api/request-otp', (req, res) => { // Admin Login
    if (req.body.email !== MY_EMAIL) return res.json({ success: false });
    adminOTP.code = Math.floor(100000 + Math.random() * 900000).toString();
    adminOTP.expires = Date.now() + 300000;
    console.log(`Admin OTP: ${adminOTP.code}`);
    transporter.sendMail({ from: 'Admin System', to: MY_EMAIL, subject: 'Admin Login', text: `OTP: ${adminOTP.code}` }, () => {});
    res.json({ success: true });
});

app.post('/api/verify-otp', (req, res) => { // Admin Verify
    if (req.body.otp === adminOTP.code && Date.now() < adminOTP.expires) {
        res.json({ success: true });
    } else {
        res.json({ success: false });
    }
});

// --- 📝 Content APIs ---
app.post('/api/save-post', (req, res) => {
    // Note: ในการใช้งานจริงควรเช็ค Admin Token ตรงนี้
    const db = readDB();
    const { id, title, embedCode, tags, images, platform, uploader } = req.body;
    
    // Auto-detect Artist info logic (ย่อ)
    let artist = { name: "Unknown", handle: "@unknown", url: "#" };
    try {
        const handleMatch = embedCode.match(/@([a-zA-Z0-9_.]+)/);
        if(handleMatch) { artist.handle = "@" + handleMatch[1]; artist.name = handleMatch[1]; artist.url = `https://twitter.com/${handleMatch[1]}`; }
    } catch(e){}

    const newPost = {
        id: id || Date.now(),
        title, tags: tags ? tags.split(',') : [], embedCode, artist, images, platform, uploader,
        uploadTime: new Date().toISOString()
    };

    if (id) {
        const idx = db.posts.findIndex(p => p.id == id);
        if (idx !== -1) db.posts[idx] = { ...db.posts[idx], ...newPost };
    } else {
        db.posts.unshift(newPost);
    }
    writeDB(db);
    res.json({ success: true });
});

app.post('/api/delete-post', (req, res) => {
    const db = readDB();
    db.posts = db.posts.filter(p => p.id != req.body.id);
    writeDB(db);
    res.json({ success: true });
});

app.get('/api/feed', (req, res) => {
    const db = readDB();
    // รวมยอด Comment/Bookmark ส่งไปให้หน้าเว็บ
    const feed = db.posts.map(p => ({
        ...p,
        commentsCount: db.comments.filter(c => c.postId == p.id).length,
        bookmarksCount: db.user_actions.filter(a => a.postId == p.id && a.type == 'bookmark').length
    }));
    res.json(feed);
});

// --- 💬 Social Action APIs ---
app.post('/api/comment', (req, res) => {
    const { postId, user, text } = req.body;
    const db = readDB();
    db.comments.push({ id: Date.now(), postId, user, text, date: new Date() });
    writeDB(db);
    res.json({ success: true });
});

app.get('/api/comments/:postId', (req, res) => {
    const db = readDB();
    res.json(db.comments.filter(c => c.postId == req.params.postId));
});

app.post('/api/bookmark', (req, res) => {
    const { postId, userId, add } = req.body; // รับ userId มาด้วยถ้ามี
    const db = readDB();
    
    // บันทึกว่า user คนนี้กด bookmark แล้ว
    if (userId) {
        const actionIdx = db.user_actions.findIndex(a => a.postId == postId && a.userId == userId && a.type == 'bookmark');
        if (add && actionIdx === -1) {
            db.user_actions.push({ postId, userId, type: 'bookmark' });
        } else if (!add && actionIdx !== -1) {
            db.user_actions.splice(actionIdx, 1);
        }
        writeDB(db);
    }
    res.json({ success: true });
});

app.listen(PORT, () => console.log(`Server running at http://localhost:${PORT}`));