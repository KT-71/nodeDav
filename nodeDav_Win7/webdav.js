const path = require('path');
const fs = require('fs');
const https = require('https');
const crypto = require('crypto');
const readline = require('readline');
const { exec, execSync } = require('child_process');

const morgan = require('morgan');
const express = require('express');
const serveIndex = require('serve-index');
const { v2: webdav } = require('webdav-server');
const multer = require('multer');
const { ZipArchive } = require('archiver');
const FtpSrv = require('ftp-srv');

// ================= 1. 狀態與設定管理 =================
const PORTS = {
    webdav: process.env.WEBDAVPORT || 26991,
    ftp: process.env.FTPPORT || 26992,
};

const state = {
    http: null,
    httpSockets: new Set(), // 追蹤連線以便在 Node 13 快速關閉
    ftp: null,
    wanHost: '127.0.0.1',
    physicalFolder: path.resolve('./webdav'),
    users: [],
    pfpIndex: 0,
    physicalFilePaths: null,
    randPassword: crypto.randomBytes(8).toString('hex'),
    isRestarting: false,
};

// 安全路徑解析（防止路徑穿越攻擊）
const resolveSafePath = (subPath = '/') => {
    const cleanSub = path.normalize(subPath).replace(/^[\/\\]+/, '');
    const target = path.resolve(state.physicalFolder, cleanSub);
    const rel = path.relative(state.physicalFolder, target);
    if (rel.startsWith('..') || path.isAbsolute(rel)) return null;
    return target;
};

const loadConfig = () => {
    try {
        const configPath = require.resolve('./config.js');
        delete require.cache[configPath];
        const config = require('./config.js');

        const paths = state.physicalFilePaths || config.physicalFilePaths || ['./public'];
        state.physicalFilePaths = paths;
        state.pfpIndex %= paths.length;
        state.physicalFolder = path.resolve(paths[state.pfpIndex]);
        state.users = [
            ...(config.serverUsers || []),
            { username: '41470', password: state.randPassword },
        ];

        console.log(`\n[Config] 路徑[${state.pfpIndex + 1}\/${paths.length}]: ${state.physicalFolder}`);
        console.log(`[Config] 載入 ${state.users.length} 位使用者 | 臨時帳號: 41470:${state.randPassword}`);
    } catch (e) {
        console.error('[Config] 讀取失敗:', e.message);
    }
};

// ================= 2. 統一日誌系統 =================
const METHOD_COLORS = {
    DELETE: 31, DELE: 31, RMD: 31,
    PUT: 33, POST: 33, STOR: 33, STOU: 33, RNTO: 33, MKCOL: 33, MKD: 33, MOVE: 33, COPY: 33,
    GET: 32, RETR: 32,
    PROPFIND: 36, PROPPATCH: 36, LIST: 36, OPTIONS: 36, HEAD: 36,
    LOGIN: 35, ABOR: 35, LOCK: 35, UNLOCK: 35,
};

const colorize = (text, code) => `\x1b[${code}m${text}\x1b[0m`;

const logger = morgan((tokens, req, res) => {
    const rawIp = req.remoteAddress || (req.socket && req.socket.remoteAddress) || (req.connection && req.connection.remoteAddress) || req.ip || '-';
    const ip = rawIp.replace(/^::ffff:/, '').padStart(15);
    const user = (req.remoteUser || 'Anonymous').padEnd(10);
    const status = res.statusCode;
    const statusColor = status >= 500 ? 31 : status >= 400 ? 33 : status >= 300 ? 36 : 32;
    const proto = colorize(req.httpVersion ? `HTTP/${req.httpVersion}` : 'FTP     ', 33);
    const method = colorize(req.method.padEnd(10), METHOD_COLORS[req.method] || 0);
    const decodedUrl = ((u) => { try { return u ? decodeURIComponent(u) : '-'; } catch (e) { return u; } })(tokens.url(req, res));

    return `${ip} - ${user} [${tokens.date(req, res, 'iso')}] ${colorize(status, statusColor)} ${proto} ${method} "${decodedUrl}"`;
}, {
    stream: { write: (msg) => process.stdout.write(msg.replace(/\\u001b/gi, '\x1b')) }
});

// ================= 3. HTTP & WebDAV 伺服器 =================
const upload = multer({
    storage: multer.diskStorage({
        destination: (req, file, cb) => {
            const targetDir = resolveSafePath(req.query.path);
            if (!targetDir) return cb(new Error('非法的路徑存取'));
            fs.mkdirSync(targetDir, { recursive: true });
            cb(null, targetDir);
        },
        filename: (req, file, cb) => {
            const targetDir = resolveSafePath(req.query.path);
            const originalName = Buffer.from(file.originalname, 'latin1').toString('utf8');
            const { name, ext } = path.parse(originalName);

            let finalName = originalName;
            let counter = 1;
            while (fs.existsSync(path.join(targetDir, finalName))) {
                finalName = `${name} (${counter++})${ext}`;
            }
            cb(null, finalName);
        }
    })
});

const authMiddleware = (userManager) => (req, res, next) => {
    const rawIp = (req.socket && req.socket.remoteAddress) || (req.connection && req.connection.remoteAddress) || req.ip || '';
    const ip = rawIp.replace(/^::ffff:/, '');
    const isLocal = /^(127\.0\.0\.1|::1|192\.168\.|10\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip);
    const authHeader = req.headers.authorization || '';

    // 嘗試解析 Basic Auth 以便在日誌顯示區網使用者名稱
    if (authHeader.startsWith('Basic ')) {
        const decoded = Buffer.from(authHeader.slice(6).trim(), 'base64').toString('utf8');
        const idx = decoded.indexOf(':');
        if (idx !== -1) {
            const [u, p] = [decoded.slice(0, idx) || 'anonymous', decoded.slice(idx + 1) || '@anonymous'];
            return userManager.getUserByNamePassword(u, p, (err, user) => {
                if (!err && user) { req.remoteUser = u; return next(); }
                if (isLocal) return next();
                res.setHeader('WWW-Authenticate', 'Basic realm="Default Realm"').status(401).send('Invalid credentials');
            });
        }
    }

    if (isLocal) return next();
    res.setHeader('WWW-Authenticate', 'Basic realm="Default Realm"').status(401).send('Authentication required');
};

const zipDownloadMiddleware = (req, res, next) => {
    if (req.method !== 'GET' || req.query.download !== 'zip') return next();

    let decodedPath;
    try { decodedPath = decodeURIComponent(req.path); } catch (e) { return res.status(400).send('無效的路徑編碼'); }

    const targetDir = resolveSafePath(decodedPath);
    if (!targetDir) return res.status(403).send('非法的路徑存取');
    if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) return res.status(404).send('找不到資料夾');

    res.attachment(`${path.basename(targetDir) || 'archive'}.zip`);
    const archive = new ZipArchive('zip', { zlib: { level: 5 } });

    archive.on('error', (err) => { if (!res.headersSent) res.status(500).send(err.message); });
    req.on('close', () => { if (!res.writableEnded) archive.abort(); });

    archive.pipe(res);
    archive.directory(targetDir, false).finalize();
};

const initHttpAndWebdav = () => new Promise((resolve) => {
    const app = express();
    const userManager = new webdav.SimpleUserManager();
    state.users.forEach(({ username, password }) => userManager.addUser(username, password));

    const davServer = new webdav.WebDAVServer({
        httpAuthentication: new webdav.HTTPBasicAuthentication(userManager, 'Default Realm')
    });
    davServer.setFileSystemSync('/', new webdav.PhysicalFileSystem(state.physicalFolder));

    // CORS
    app.use((req, res, next) => {
        res.header('Access-Control-Allow-Origin', '*'); // 或設為 '*'
        res.header('Access-Control-Allow-Methods', 'GET, POST, PUT, DELETE, OPTIONS');
        res.header('Access-Control-Allow-Headers', 'Content-Type, Authorization');
        if (req.method === 'OPTIONS') return res.sendStatus(204);
        next();
    });

    app.use(logger);
    app.use(authMiddleware(userManager));
    app.post('/upload', upload.array('files[]'), (req, res) => {
        if (!req.files || !req.files.length) return res.status(400).send('沒有選擇檔案');
        res.status(200).send(`成功上傳 ${req.files.length} 個檔案！`);
    });
    app.use(zipDownloadMiddleware);

    const webdavMethods = new Set(['OPTIONS', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK', 'PUT', 'DELETE', 'POST']);
    const davMiddleware = webdav.extensions.express('/', davServer);
    app.use((req, res, next) => webdavMethods.has(req.method) ? davMiddleware(req, res, next) : next());

    app.use('/', express.static(state.physicalFolder, { acceptRanges: true, redirect: false, index: false }));
    app.use('/', serveIndex(state.physicalFolder, { icons: true, view: 'details', template: 'index.html' }));

    state.http = app.listen(PORTS.webdav, '0.0.0.0', () => {
        console.log(`[Server]  - WebDAV : http://${state.wanHost}:${PORTS.webdav}/`);
        resolve();
    });

    // 追蹤所有活躍的 TCP 連線，取代 Node 18 的 closeAllConnections()
    state.http.on('connection', (socket) => {
        state.httpSockets.add(socket);
        socket.on('close', () => state.httpSockets.delete(socket));
    });
});

// ================= 4. FTP 伺服器 =================
const initFtpSrv = async () => {
    state.ftp = new FtpSrv({
        url: `ftp://0.0.0.0:${PORTS.ftp}`,
        pasv_url: () => state.wanHost,
        pasv_min: 27031,
        pasv_max: 27037,
    });

    const logFtp = (ip, remoteUser, method, filePath, status = 200) => {
        const url = filePath.replace(state.physicalFolder, '').replace(/\\/g, '/') || '/';
        logger({ connection: { remoteAddress: ip }, method, url, remoteUser }, { statusCode: status }, () => { });
    };

    state.ftp.on('login', ({ connection, username, password }, resolve, reject) => {
        const valid = state.users.some(u => u.username === username && u.password === password);
        logFtp(connection.ip, username, 'LOGIN', `user:${username}`, valid ? 200 : 401);
        if (!valid) return reject(new Error('帳號密碼錯誤'));

        const events = { RETR: 200, STOR: 201, RNTO: 200 };
        Object.entries(events).forEach(([evt, code]) => {
            connection.on(evt, (err, filePath) => { if (!err) logFtp(connection.ip, username, evt, filePath, code); });
        });
        connection.on('error', (err) => console.error(`[FTP Error] ${err.message}`));

        resolve({ root: state.physicalFolder });
    });

    console.log(`[Server]  - FTP    : ftp://${state.wanHost}:${PORTS.ftp}/`);
    console.log('[Server] 混合伺服器已就緒\n');
    await state.ftp.listen();
};

// ================= 5. 生命週期與按鍵控制 =================
const getPublicIp = () => new Promise((resolve) => {
    const req = https.get('https://api.ipify.org', { timeout: 3000 }, (res) => {
        let data = '';
        res.on('data', chunk => data += chunk);
        res.on('end', () => resolve(res.statusCode === 200 ? data.trim() : '127.0.0.1'));
    });
    req.on('error', () => resolve('127.0.0.1'));
    req.on('timeout', function () { this.destroy(); resolve('127.0.0.1'); });
});

const restartServers = async (reason = '') => {
    if (state.isRestarting) return;
    state.isRestarting = true;
    if (reason) { console.clear(); console.log(reason); }

    if (state.http) {
        // 強制銷毀殘留的 Keep-Alive 連線，避免 Node 13 close() 卡住
        state.httpSockets.forEach((socket) => socket.destroy());
        state.httpSockets.clear();
        await new Promise(r => state.http.close(r));
        state.http = null;
    }
    if (state.ftp) {
        await state.ftp.close();
        state.ftp = null;
    }

    state.wanHost = await getPublicIp();
    loadConfig();
    await initHttpAndWebdav();
    await initFtpSrv();
    state.isRestarting = false;
};

// 啟動與檔案監控
restartServers();

let watchTimer = null;
if (fs.existsSync('./config.js')) {
    fs.watch('./config.js', (event) => {
        if (event !== 'change') return;
        clearTimeout(watchTimer);
        state.physicalFilePaths = null;
        watchTimer = setTimeout(() => restartServers('偵測到設定變更，重新啟動中...'), 500);
    });
}

// 終端機快捷鍵映射（相容 Windows 7 PowerShell 2.0）
function getClipboardTextWindows() {
    try {
        const psScript = 'Add-Type -AssemblyName System.Windows.Forms; [Console]::OutputEncoding = [System.Text.Encoding]::UTF8; [System.Windows.Forms.Clipboard]::GetText()';
        const command = `powershell -NoProfile -STA -Command "${psScript}"`;
        const stdout = execSync(command, { encoding: 'utf8' });
        return stdout.trim();
    } catch (error) {
        console.error('無法讀取 Windows 剪貼簿:', error.message);
        return '';
    }
}
function checkClipboardPath() {
    try {
        // 去除在 Win7 檔案總管「複製為路徑」時可能自帶的雙引號
        const clipboardText = getClipboardTextWindows().replace(/^"|"$/g, '');
        console.log(`剪貼簿內容: "${clipboardText}"`);

        // 2. 檢查路徑是否存在
        if (!clipboardText || !fs.existsSync(clipboardText)) {
            console.log('❌ 失敗：該路徑在系統中不存在。');
            return null;
        }

        // 3. 檢查是否為資料夾（排除檔案）
        const stats = fs.statSync(clipboardText);
        if (!stats.isDirectory()) {
            console.log('❌ 失敗：該路徑存在，但它是一個檔案，不是資料夾。');
            return null;
        }

        // 驗證成功，儲存到變數中
        console.log(`✅ 成功！已儲存有效資料夾路徑：${clipboardText}`);
        return clipboardText;
    } catch (error) {
        console.error('❌ 檢查路徑時發生錯誤:', error.message);
        return null;
    }
}
readline.emitKeypressEvents(process.stdin);
if (process.stdin.isTTY) process.stdin.setRawMode(true);
const KEY_ACTIONS = {
    r: () => restartServers('手動重新啟動中...'),
    n: () => { state.pfpIndex++; restartServers('切換物理資料夾路徑，重新啟動中...'); },
    tab: () => exec('start notepad.exe "config.js"'),
    p: () => { execSync(`echo ${state.randPassword}| clip`); console.log(`[Info] 已複製臨時密碼: ${state.randPassword}`); },
    o: () => execSync(`start explorer "${state.physicalFolder}"`),
    v: () => {
        const tmpPath = checkClipboardPath();
        if (!tmpPath) return;
        state.pfpIndex = state.physicalFilePaths.length;
        state.physicalFilePaths.push(tmpPath);
        restartServers('切換物理資料夾路徑，重新啟動中...');
    },
};
const CTRL_KEY_ACTIONS = {
    c: () => process.exit(),
};
process.stdin.on('keypress', (_, key) => {
    if (!key) return;
    if (key.ctrl) { if (CTRL_KEY_ACTIONS[key.name]) CTRL_KEY_ACTIONS[key.name](); }
    else { if (KEY_ACTIONS[key.name]) KEY_ACTIONS[key.name](); }
});
