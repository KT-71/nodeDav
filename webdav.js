const path = require('path');
const fs = require('fs');

// 取得公網 IP
const https = require('https');
// Logger
const morgan = require('morgan');

// HTTP / WEBDAV 伺服器
const express = require('express');
const serveIndex = require('serve-index');
const { v2: webdav } = require('webdav-server');
const multer = require('multer');
const { ZipArchive } = require('archiver');


// FTP 伺服器
const FtpSrv = require('ftp-srv');

// 全域變數
let httpServer = null;
let ftpServer = null;
let davServer = null; // 提到全域以便關閉

let wanHost = '127.0.0.1';
const webdavPort = process.env.WEBDAVPORT || 26991;
const ftpPort = process.env.FTPPORT || 26992;

let physicalFolder = path.resolve('./webdav');
let serverUsers = [];
const randPassword = require('crypto').randomBytes(8).toString('hex');


// Logger
morgan.token('colored-status', (req, res) => {
    const status = res.statusCode;
    let color = '\x1b[0m'; // 預設重置 (Reset)

    if (status >= 500) color = '\x1b[31m';      // 紅色 (Red)
    else if (status >= 400) color = '\x1b[33m'; // 黃色 (Yellow)
    else if (status >= 300) color = '\x1b[36m'; // 青色 (Cyan)
    else if (status >= 200) color = '\x1b[32m'; // 綠色 (Green)

    return `${color}${status}\x1b[0m`; // 格式：顏色碼 + 狀態碼 + 重置碼
});
morgan.token('colored-http-ver', (req, res) => {
    const httpVersion = req.httpVersion ? `HTTP/${req.httpVersion}` : 'FTP     ';
    return `\x1b[33m${httpVersion}\x1b[0m`;
});
morgan.token('colored-method', (req, res) => {
    const { method } = req;
    let color = '\x1b[0m'; // 預設重置

    if (['DELETE', 'DELE', 'RMD'].includes(method)) { color = '\x1b[31m'; } // 紅色：刪除類
    else if (['PUT', 'POST', 'STOR', 'STOU', 'RNTO', 'MKCOL', 'MKD', 'MOVE', 'COPY'].includes(method)) { color = '\x1b[33m'; } // 黃色：寫入 / 修改 / 移動類
    else if (['GET', 'RETR'].includes(method)) { color = '\x1b[32m'; } // 綠色：下載 / 讀取類
    else if (['PROPFIND', 'PROPPATCH', 'LIST', 'OPTIONS', 'HEAD'].includes(method)) { color = '\x1b[36m'; } // 青色：查詢 / 探測 / 屬性類
    else if (['LOGIN', 'ABOR', 'LOCK', 'UNLOCK'].includes(method)) { color = '\x1b[35m'; } // 洋紅色：狀態 / 驗證 / 鎖定類

    // 改為 10 格對齊，容納最長的 PROPPATCH (9字元)
    return `${color}${method.padEnd(10, ' ')}\x1b[0m`;
});
morgan.token('padded-ip', (req, res) => {
    // 1. 取得 IP 並移除 IPv6 映射前綴 ::ffff:
    let ip = req.remoteAddress || req.socket?.remoteAddress || req.ip || '-';
    ip = ip.replace(/^::ffff:/, '');

    return ip.padStart(15, ' ');
});
morgan.token('remote-user', (req, res) => {
    let user = req.remoteUser || req.user?.name;

    // 若沒有經過 authMiddleware（例如區網免密碼），嘗試安全解析 Header
    if (!user && req.headers.authorization?.startsWith('Basic ')) {
        try {
            const decoded = Buffer.from(req.headers.authorization.slice(6).trim(), 'base64').toString('utf8');
            const colonIndex = decoded.indexOf(':');
            if (colonIndex !== -1) {
                user = decoded.slice(0, colonIndex);
            }
        } catch (e) {
            // 忽略解析錯誤，維持 Anonymous
        }
    }

    return (user || 'Anonymous').padEnd(10, ' ');
});

// const format = ':remote-addr - :remote-user [:date[clf]] ":method :url HTTP/:http-version" :colored-status :res[content-length] ":referrer" ":user-agent"';
// const format = ':padded-ip - :remote-user [:date[iso]] :colored-status :colored-http-ver :colored-method ":url"';
// const morganMiddleware = morgan(format);
const morganMiddleware = morgan((tokens, req, res) => {
    return [
        tokens['padded-ip'](req, res),
        '-',
        tokens['remote-user'](req, res),
        `[${tokens.date(req, res, 'iso')}]`,
        tokens['colored-status'](req, res),
        tokens['colored-http-ver'](req, res),
        tokens['colored-method'](req, res),
        `"${tokens.url(req, res)}"`
    ].join(' ');
}, {
    stream: {
        write: (message) => {
            // 強制把任何被二次轉義的 \u001b 還原成真正的 ESC 控制字元
            const cleanMsg = message.replace(/\\u001b/gi, '\x1b');
            process.stdout.write(cleanMsg);
        }
    }
});

let pfpIndex = 0;
const readConfig = () => {
    console.log(``);
    try {
        const configPath = require.resolve('./config.js');
        delete require.cache[configPath];

        const config = require('./config.js');
        const i = pfpIndex % config.physicalFilePaths.length;
        physicalFolder = path.resolve(config.physicalFilePaths[i]);
        console.log(`[Config] 檔案路徑已設定為: ${physicalFolder}`);

        serverUsers = [
            ...(config.serverUsers || []),
            { username: '41470', password: randPassword }
        ];
        console.log(`[Config] 讀取使用者清單[${serverUsers.length}], 隨機使用者: 41470:${randPassword}`);
    } catch (e) {
        console.error("[Config] 讀取設定檔失敗:", e.message);
    }
}


// HTTP / WEBDAV 伺服器
const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        // 從前端 Query 參數或 Header 獲取目前瀏覽的相對路徑 (例如: /documents/work)
        const relativePath = req.query.path || '/';
        const targetDir = path.resolve(physicalFolder, relativePath.replace(/^\/+/, ''));
        if (!targetDir.startsWith(physicalFolder)) {
            return cb(new Error('非法的路徑存取'));
        }

        // 確保目錄存在
        if (!fs.existsSync(targetDir)) {
            fs.mkdirSync(targetDir, { recursive: true });
        }
        cb(null, targetDir);
    },
    filename: (req, file, cb) => {
        // 1. 解析原始檔名
        const originalName = Buffer.from(file.originalname, 'latin1').toString('utf8');

        // 2. 取得目標目錄路徑
        const relativePath = req.query.path || '/';
        const targetDir = path.join(physicalFolder, relativePath);

        // 分離檔名與副檔名 (例如: "report", ".pdf")
        const ext = path.extname(originalName);
        const baseName = path.basename(originalName, ext);

        let finalName = originalName;
        let fullPath = path.join(targetDir, finalName);
        let counter = 1;

        // 使用迴圈檢查，如果檔案存在就加上序號，直到不存在為止
        while (fs.existsSync(fullPath)) {
            finalName = `${baseName} (${counter})${ext}`;
            fullPath = path.join(targetDir, finalName);
            counter++;
        }

        cb(null, finalName);
    }
});
const upload = multer({ storage: storage });

const initHttpAndWebdav = async () => {
    const app = express();
    app.use(morganMiddleware);

    // 1. WebDAV 權限設定
    const userManager = new webdav.SimpleUserManager();
    serverUsers.forEach(({ username, password }) => { userManager.addUser(username, password); });

    // 2. 設定 WebDAV 伺服器
    davServer = new webdav.WebDAVServer({
        httpAuthentication: new webdav.HTTPBasicAuthentication(userManager, 'Default Realm')
    });
    davServer.setFileSystemSync('/', new webdav.PhysicalFileSystem(physicalFolder));

    // 3. 建立一個通用的驗證中間件
    const authMiddleware = (req, res, next) => {
        // 1. 取得真實連線 IP 並判斷是否為區域網路
        let clientIp = req.connection?.remoteAddress || req.socket?.remoteAddress || req.ip || '';
        clientIp = clientIp.replace(/^::ffff:/, '');

        const isLocal =
            clientIp === '127.0.0.1' || clientIp === '::1' ||
            clientIp.startsWith('192.168.') || clientIp.startsWith('10.') ||
            /^172\.(1[6-9]|2[0-9]|3[0-1])\./.test(clientIp);

        if (isLocal) {
            return next();
        }

        // 2. 檢查 Header 是否存在且為 Basic 驗證格式
        const authHeader = req.headers.authorization;
        if (!authHeader || !authHeader.startsWith('Basic ')) {
            res.setHeader('WWW-Authenticate', 'Basic realm="Default Realm"');
            return res.status(401).send('Authentication required');
        }

        // 3. 安全解碼 Base64（避免異常字串導致崩潰）
        let decoded = '';
        try {
            const base64Credentials = authHeader.slice(6).trim(); // 去掉 'Basic '
            decoded = Buffer.from(base64Credentials, 'base64').toString('utf8');
        } catch (err) {
            res.setHeader('WWW-Authenticate', 'Basic realm="Default Realm"');
            return res.status(401).send('Invalid authorization header');
        }

        // 4. 使用 indexOf(':') 切割帳號與密碼，確保密碼中的 ':' 不會被截斷
        const colonIndex = decoded.indexOf(':');
        if (colonIndex === -1) {
            res.setHeader('WWW-Authenticate', 'Basic realm="Default Realm"');
            return res.status(401).send('Invalid authorization format');
        }

        let username = decoded.slice(0, colonIndex);
        let password = decoded.slice(colonIndex + 1);

        if (!username && !password) {
            username = 'anonymous';
            password = '@anonymous';
        }

        // 5. 驗證帳密
        userManager.getUserByNamePassword(username, password, (err, user) => {
            if (err || !user) {
                res.setHeader('WWW-Authenticate', 'Basic realm="Default Realm"');
                return res.status(401).send('Invalid username or password');
            }
            req.remoteUser = username; // 順便寫入 req，讓 morgan 可以直接讀取
            return next();
        });
    };
    // 所有的請求（不管是 WebDAV 還是瀏覽器 GET）都要先過這關
    app.use(authMiddleware);

    // 4. 上傳檔案用的 API
    app.post('/upload', upload.array('files[]'), (req, res) => {
        if (!req.files || req.files.length === 0) {
            return res.status(400).send('沒有選擇檔案');
        }

        // 您可以在這裡透過 req.files 陣列處理每個檔案的資訊
        console.log(`成功接收到 ${req.files.length} 個檔案`);

        res.status(200).send('檔案上傳成功！');
    });

    // 4.5 打包下載當前資料夾 ZIP 的中間件 (僅攔截 GET 且帶有 ?download=zip)
    app.use((req, res, next) => {
        if (req.method !== 'GET' || req.query.download !== 'zip') {
            return next();
        }

        // 解析請求路徑
        let decodedPath = '/';
        try {
            decodedPath = decodeURIComponent(req.path);
        } catch (e) {
            return res.status(400).send('無效的路徑編碼');
        }

        // 修正：同時移除開頭的 / 與 \，避免在 Windows 下被 path.resolve 當成磁碟根目錄 (C:\)
        const relativeSubPath = path.normalize(decodedPath).replace(/^[\/\\]+/, '');
        const targetDir = path.resolve(physicalFolder, relativeSubPath);

        // 安全檢查：使用 path.relative 確保 targetDir 仍在 physicalFolder 內（含等於 physicalFolder 本身）
        const relativeCheck = path.relative(physicalFolder, targetDir);
        if (relativeCheck.startsWith('..') || path.isAbsolute(relativeCheck)) {
            return res.status(403).send('非法的路徑存取');
        }

        if (!fs.existsSync(targetDir) || !fs.statSync(targetDir).isDirectory()) {
            return res.status(404).send('找不到指定的資料夾');
        }

        // 設定下載檔名（若在根目錄則使用 physicalFolder 的資料夾名稱）
        const folderName = path.basename(targetDir) || 'archive';
        res.attachment(`${folderName}.zip`);

        // 建立 ZIP 串流 (level: 1 速度最快、CPU 負擔最低，適合區網大檔傳輸；可依需求調為 5)
        const archive = new ZipArchive({ zlib: { level: 5 } });

        archive.on('error', (err) => {
            console.error('[ZIP 打包錯誤]:', err.message);
            if (!res.headersSent) {
                res.status(500).send('壓縮檔案時發生錯誤');
            }
        });

        req.on('close', () => {
            if (!res.writableEnded) {
                archive.abort();
            }
        });

        archive.pipe(res);
        archive.directory(targetDir, false);
        archive.finalize();
    });

    // 5. 建立一個 Express 中間件來串接 WebDAV
    const webdavMiddleware = webdav.extensions.express('/', davServer);

    // 6. 設定路由邏輯, 給一般的 WebDAV 軟體使用
    // 如果是 WebDAV 專用方法（如 PROPFIND），交給 webdavServer
    // 如果是普通 GET 請求且是目錄，交給 serve-index
    app.use((req, res, next) => {
        const isWebDAVMethod = [
            'OPTIONS', 'PROPFIND', 'PROPPATCH', 'MKCOL', 'COPY', 'MOVE', 'LOCK', 'UNLOCK',
            'PUT', 'DELETE', 'POST'
        ].includes(req.method);
        if (isWebDAVMethod) { return webdavMiddleware(req, res, next); }
        next();
    });

    // 7. 針對瀏覽器的 GET 請求：顯示目錄索引與檔案下載
    app.use('/', express.static(physicalFolder, {
        acceptRanges: true, // 確保啟用 Range 請求
        fallthrough: true,  // 如果不是檔案，交給下一個中間件處理
        index: false        // 跳過 index.html
    }));
    app.use('/', serveIndex(physicalFolder, { icons: true, view: 'details', template: 'index.html' }));

    console.log(`[Server]  - WebDAV     : http://${wanHost}:${webdavPort}/`);
    httpServer = app.listen(webdavPort, '0.0.0.0', () => {
        console.log('[Server] 混合伺服器已啟動\n');
    });
}


// FTP 伺服器
const initFtpSrv = async () => {
    ftpServer = new FtpSrv({
        url: `ftp://0.0.0.0:${ftpPort}`,
        pasv_url: (wanHost) => wanHost, // 使用動態取得的外部 IP
        pasv_min: 27031,
        pasv_max: 27037,
        // tls: require('./tls.js').getTlsCredentials();
    });

    // 建立一個專為 FTP 用的「偽裝日誌」函數
    const logFtpAction = (reqData) => {
        // 建立虛擬的 req 和 res 來騙過 morgan
        const fakeReq = {
            connection: { remoteAddress: reqData.ip }, headers: { 'user-agent': 'FTP-Client', 'referer': '-' },
            method: reqData.method, // 例如: 'RETR', 'STOR', 'USER'
            url: reqData.url.replace(physicalFolder, '').replace(/\\/g, '/'),       // 檔案路徑
            remoteUser: reqData.remoteUser
            // httpVersion: '1.1', httpVersionMajor: 1, httpVersionMinor: 1,
        };

        const fakeRes = {
            statusCode: reqData.status || 200,
            getHeader: (key) => (key === 'content-length' ? reqData.size || 0 : undefined),
            setHeader: () => { }, end: () => { }
        };

        // 直接執行 morgan
        morganMiddleware(fakeReq, fakeRes, () => { });
    };

    ftpServer.on('login', ({ connection, username, password }, resolve, reject) => {
        const user = serverUsers.find(u => u.username === username && u.password === password);

        // 1. 先驗證帳密，失敗直接記錄 401 並拒絕
        if (!user) {
            logFtpAction({ ip: connection.ip, remoteUser: username, method: 'LOGIN', url: `user:${username}`, status: 401 });
            return reject(new Error('帳號密碼錯誤'));
        }

        // 2. 驗證成功才記錄 200
        logFtpAction({ ip: connection.ip, remoteUser: username, method: 'LOGIN', url: `user:${username}`, status: 200 });

        // 3. 補齊常見 FTP 操作事件（與 morgan 顏色設定對應）
        connection.on('RETR', (e, filePath) => { if (!e) logFtpAction({ ip: connection.ip, remoteUser: username, method: 'RETR', url: filePath, status: 200 }); });
        connection.on('STOR', (e, filePath) => { if (!e) logFtpAction({ ip: connection.ip, remoteUser: username, method: 'STOR', url: filePath, status: 201 }); });
        connection.on('RNTO', (e, filePath) => { if (!e) logFtpAction({ ip: connection.ip, remoteUser: username, method: 'RNTO', url: filePath, status: 200 }); });
        // connection.on('DELE', (e, filePath) => { if (!e) logFtpAction({ ip: connection.ip, remoteUser: username, method: 'DELE', url: filePath, status: 200 }); });
        // connection.on('RMD', (e, filePath) => { if (!e) logFtpAction({ ip: connection.ip, remoteUser: username, method: 'RMD', url: filePath, status: 200 }); });
        // connection.on('MKD', (e, filePath) => { if (!e) logFtpAction({ ip: connection.ip, remoteUser: username, method: 'MKD', url: filePath, status: 201 }); });

        connection.on('error', (err) => {
            console.error(`[${new Date().toISOString()}] FTP Error: ${err.message}`);
        });

        return resolve({ root: physicalFolder });
    });

    console.log(`[Server]  - FTP Server :  ftp://${wanHost}:${ftpPort}/`);
    await ftpServer.listen();
}

const getPublicIp = () => {
    return new Promise((resolve) => {
        const req = https.get('https://api.ipify.org', { timeout: 3000 }, (res) => {
            if (res.statusCode !== 200) {
                res.resume(); // 釋放記憶體
                return resolve('127.0.0.1');
            }
            let data = '';
            res.on('data', (chunk) => { data += chunk; });
            res.on('end', () => resolve(data.trim() || '127.0.0.1'));
        });

        req.on('timeout', () => { req.destroy(); resolve('127.0.0.1'); });
        req.on('error', () => resolve('127.0.0.1'));
    });
};

const startServers = async () => {
    // 取得公網 IP
    wanHost = await getPublicIp();
    readConfig();
    await initHttpAndWebdav();
    await initFtpSrv();
}

const stopAllServers = async () => {
    console.log('正在停止所有伺服器...');
    if (httpServer) {
        httpServer.closeAllConnections?.(); // 強制斷開 Keep-Alive 連線
        await new Promise((resolve) => httpServer.close(resolve));
        httpServer = null;
        davServer = null;
    }
    if (ftpServer) {
        await ftpServer.close();
        ftpServer = null;
    }
}

// 監控檔案更動 (加入防抖)
let watchTimer = null;
const watchAndReload = () => {
    fs.watch('./config.js', (eventType) => {
        if (eventType === 'change') {
            clearTimeout(watchTimer);
            watchTimer = setTimeout(async () => {
                console.clear();
                console.log('偵測到設定變更，重新啟動中...');
                await stopAllServers();
                await startServers();
            }, 500); // 500ms 緩衝
        }
    });
}

(async () => {
    await startServers();
    watchAndReload();
})();


// 準備監聽按鍵
require('readline').emitKeypressEvents(process.stdin);
if (process.stdin.isTTY) { process.stdin.setRawMode(true); }

// 監聽按鍵事件
process.stdin.on('keypress', (str, key) => {
    // 處理 Ctrl+C 結束
    if (key.ctrl && key.name === 'c') { process.exit(); }

    // 按下 R 時重新啟動伺服器
    if (key.name === 'r') {
        console.clear();
        console.log('重新啟動中...');
        stopAllServers().then(startServers);
    }

    // 按下 Tab 時執行指定程式碼
    if (key.name === 'tab') { require('child_process').exec('config.js'); }

    // 按下時執行指定程式碼
    if (key.name === 'p') {
        console.log('複製隨機密碼到剪貼簿...');
        require('child_process').execSync(`echo ${randPassword} | clip`);
    }

    if (key.name === 'o') {
        require('child_process').execSync(`start explorer "${physicalFolder}"`);
    }

    if (key.name === 'n') {
        ++pfpIndex;
        console.clear();
        console.log('更換物理資料夾路徑, 重新啟動中...');
        stopAllServers().then(startServers);
    }
});
