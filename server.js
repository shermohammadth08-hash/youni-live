// Chai Live — PUBLIC version (Railway free tier) — server + real-time live chat (socket.io) + real Go Live video (WebRTC signalling) + PWA (installable app)
// PUBLIC mode: agar PORT environment variable set hai (Railway khud deta hai),
// to server sirf usi ek HTTP port par chalta hai — platform khud HTTPS deta hai,
// is liye certificate ki zaroorat nahi. PORT set nahi hai to local mode:
// HTTP port 3000 + HTTPS port 3443 (self-signed cert), bilkul v6 jaisa.
// ACCOUNTS BACHANA (v7): users.json ab DATA_DIR mein save hota hai.
// Railway par DATA_DIR=/data set karein aur /data par ek Volume lagayein —
// phir restart ya redeploy par bhi accounts nahi mitenge. DATA_DIR set nahi hai
// to users.json hamesha ki tarah app folder mein save hota hai (local mode).
// GIFTS + COINS (v12): har user ke users.json record mein coins, beans
// (gift se kamai), giftsReceived aur lastClaim (rozana free coins ki tareekh)
// rehte hain. Naye user ko 5000 welcome coins; roz 500 free coins claim.
// POST /api/gift se coins kat te hain aur host ke beans barhte hain; socket
// par "gift" event se room ke sab log gift dekhte hain (nakli gift rokne ke
// liye ek dafa ka token — sirf asal payment ke baad broadcast hota hai).
// REPORT / BLOCK (v8): blocks.json { blocker: [blocked, ...] } aur reports.json
// [ { by, target, reason, text, room, time } ] bhi DATA_DIR mein save hote hain.
// Server chat sirf un viewers ko bhejta hai jinhon ne sender ko block nahi kiya,
// blocked host ke live room Home feed mein chhupte hain, blocked user live room
// mein join nahi kar sakta, aur host apne room ke watcher ko block karke
// nikaal sakta hai.
// - manifest.webmanifest, sw.js aur icons serve hote hain (PWA install ke liye); sw.js par no-cache headers.
// - index.html serve karta hai — HTTP port 3000 AND HTTPS port 3443 (self-signed cert)
// - HTTPS is liye: phone ka camera sirf secure connection (HTTPS / localhost) par chalta hai.
//   Phone https://<LAN-IP>:3443 se host kar sakta hai; laptop http://localhost:3000 se.
// - POST /api/register aur POST /api/login — users users.json mein save hote hain,
//   password scrypt (salted) hash ki shakal mein, seedha (plaintext) kabhi nahi rakha jata.
//   Purane accounts ka SHA-256 hash pehli kamyab login par scrypt mein upgrade ho jata hai.
// - V76-new: POST /api/auth/* — email OTP signup/login, forgot password, Google sign-in,
//   aur purane accounts ke liye email link (migration). POST /api/admin/* — sirf owner (admin token).
// - users.json, cert.pem aur key.pem kabhi file ki tarah serve nahi hote.
const http = require("http");
const https = require("https");
const os = require("os");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const selfsigned = require("selfsigned");
const { Server } = require("socket.io");
// V76-new: Complete Authentication + Single Admin Owner.
// V81: OTP email — Resend (RESEND_API_KEY) pehle, phir Gmail SMTP (SMTP_*); koi provider nahi to saaf error.
// V83: Brevo (BREVO_API_KEY) SAB SE PEHLE — kisi bhi email ko bhejta hai (300/day free, hamesha free, na card na domain);
// Brevo fail ho to Resend fallback, phir SMTP. Brevo HTTP API use hota hai (Railway Free par SMTP band hai).
// V84: OTP email ka design — ToolZone jaisa branded template (otpEmailHtml): dark navy header + gold Chai Live logo,
// bada code, expiry + ignore lines, footer link. Brevo aur Resend dono wahi template use karte hain.
// mein code screen par dikhaya jata hai (sirf dev ke liye — production mein provider set karein).
let nodemailer = null;
try { nodemailer = require("nodemailer"); } catch (e) { nodemailer = null; }
let firebaseAdmin = null;
try { firebaseAdmin = require("firebase-admin"); } catch (e) { firebaseAdmin = null; } // V99: FCM Admin SDK — optional; push band rehta hai jab tak install + config na ho
// V76-new: Admin Panel ka owner — SIRF is email wala account admin hai. Railway variable OWNER_EMAIL se badal sakte hain.
const OWNER_EMAIL = (process.env.OWNER_EMAIL || "younusthaheem07@gmail.com").toLowerCase();
// V76-new: Google Sign-In ke liye Google Cloud OAuth Client ID (Railway variable GOOGLE_CLIENT_ID).
// Client ID nahi hai to Google button "not set up" batayega — email login tab bhi poora kaam karta hai.
const GOOGLE_CLIENT_ID = process.env.GOOGLE_CLIENT_ID || "";
const OTP_EXPIRY_MS = 10 * 60 * 1000; // OTP 10 minute mein expire
const OTP_RESEND_MS = 60 * 1000; // V81: dobara OTP 60 second ke baad (user ki requirement)
const OTP_MAX_SEND_PER_HOUR = 5; // ek email par ghante mein zyada se zyada 5 OTP
const OTP_MAX_ATTEMPTS = 5; // ek OTP par zyada se zyada 5 ghalat koshishein
const VERIFY_TOKEN_MS = 15 * 60 * 1000; // OTP verify ke baad ka token 15 minute
// V92: admin session ki koi expiry NAHI — ek dafa login to jab tak owner khud
// logout na kare, session khatam nahi hota (refresh / deploy / Railway sleep-wake
// par bhi nahi). Logout (panel se) token foran revoke kar deta hai — wahi ek tareeqa
// hai session khatam karne ka. (24 ghante expiry wala constant hata diya gaya — V91 tak 24 ghante tha.)
// V93: Complete Live & Moderation Management System — admin-only live-room
// control (live-rooms list, end-live, kick/mute participant), moderation audit
// log (moderation.json, append-only, cap 5000), report lifecycle statuses
// (pending / under-review / resolved / dismissed), temporary + permanent bans
// (expiry sweep), aur banned-users list. Har admin action moderation.json mein log hota hai.
const MIN_SIGNUP_AGE = 13; // sign up ke liye kam se kam umar

const PORT = 3000;
const HTTPS_PORT = 3443;
// Public hosting (jaise Render) ek PORT environment variable deta hai.
// Us waqt sirf usi port par ek HTTP server chalta hai; platform khud HTTPS deta hai.
const HOST_PORT = process.env.PORT ? parseInt(process.env.PORT, 10) : null;
// DATA_DIR: jahan users.json save hoga. Railway par Volume /data par lagayein
// aur variable DATA_DIR=/data set karein — accounts restart par bhi bachenge.
// Warna (local mode) users.json app folder mein hi rehta hai.
const DATA_DIR = process.env.DATA_DIR || __dirname;
const USERS_FILE = path.join(DATA_DIR, "users.json");
const CERT_FILE = path.join(__dirname, "cert.pem");
const KEY_FILE = path.join(__dirname, "key.pem");
// v8: Report/Block — blocks.json { blockerName: [blockedName, ...] },
// reports.json [ { by, target, reason, text, room, time } ].
// Dono files DATA_DIR mein rehti hain (Railway: /data volume) aur
// pehli dafa use hone par banti hain — users.json jaisa hi tareeqa.
const BLOCKS_FILE = path.join(DATA_DIR, "blocks.json");
const AVATAR_DIR = path.join(DATA_DIR, "avatars"); // v24: profile photos
const REPORTS_FILE = path.join(DATA_DIR, "reports.json");
// V76-new: OTP store, admin account, aur database backups — sab DATA_DIR mein (Railway: /data volume).
const OTPS_FILE = path.join(DATA_DIR, "otps.json");
const ADMIN_FILE = path.join(DATA_DIR, "admin.json");
const BACKUP_DIR = path.join(DATA_DIR, "backups");
// V103: core store files — backupDatabase() bhi inhi ki copy banata hai.
const STORE_FILES = ["users.json", "blocks.json", "reports.json", "gifts.json", "daily.json", "lives.json", "dms.json", "transactions.json", "tickets.json", "schedules.json", "otps.json", "admin.json", "admin-sessions.json", "moderation.json", "gift-catalog.json", "vip-plans.json", "notifications.json", "notification-inbox.json", "app-settings.json", "legal.json", "settings-log.json", "push-tokens.json", "room-stats.json"];
function newestBackupDirWith(file) {
  try {
    if (!fs.existsSync(BACKUP_DIR)) return "";
    const dirs = fs.readdirSync(BACKUP_DIR).filter(function(d){ try { return fs.statSync(path.join(BACKUP_DIR, d)).isDirectory(); } catch (e) { return false; } }).sort();
    for (let i = dirs.length - 1; i >= 0; i--) {
      if (fs.existsSync(path.join(BACKUP_DIR, dirs[i], file))) return path.join(BACKUP_DIR, dirs[i]);
    }
  } catch (e) {}
  return "";
}
// V103 F4: missing/corrupt store file ho aur backup mein copy ho to boot se PEHLE (koi loader chalne se pehle)
// restore karein — warna loader khamoshi se khaali DB de deta hai. Backup na ho aur file corrupt ho to
// loud ERROR log ho; fresh install (file hi nahi, backup bhi nahi) mein kuch nahi hota.
function restoreStoresFromBackup() {
  STORE_FILES.forEach(function(f){
    const src = path.join(DATA_DIR, f);
    let bad = false;
    if (fs.existsSync(src)) {
      try { JSON.parse(fs.readFileSync(src, "utf8")); } catch (e) { bad = true; }
    }
    if (fs.existsSync(src) && !bad) return;
    const dir = newestBackupDirWith(f);
    if (dir) {
      try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.copyFileSync(path.join(dir, f), src); console.error("V103 RESTORED " + f + " from backup " + dir + (bad ? " (corrupt file replaced)" : " (missing file)")); } catch (e) { console.error("V103 ERROR: " + f + " restore nahi hua:", e.message); }
    } else if (bad) {
      console.error("V103 ERROR: " + f + " is corrupt/unreadable and NO backup copy exists — starting with empty data for this store. Delete the file or restore it manually.");
    }
  });
}
restoreStoresFromBackup();
// v12: Gifts — client ke GIFT_DEFS se rate milne chahiye (Rose 10, Heart 50,
// Diamond 200, Crown 500, Sports Car 1500, Rocket 3000, Palace 5000, Yacht 9999).
const GIFTS = { rose: 10, heart: 50, gem: 200, crown: 500, car: 1500, rocket: 3000, castle: 5000, yacht: 9999 };
// V94: Gift catalog — gift-catalog.json (DATA_DIR). GIFTS constant ab sirf seed hai;
// asal price/enabled catalog se aati hai. Price badalne se gifts.json ki purani history nahi badalti (us mein cost save hai).
const GIFT_CATALOG_FILE = path.join(DATA_DIR, "gift-catalog.json");
const GIFT_ICONS = { rose: "🌹", heart: "❤️", gem: "💎", crown: "👑", car: "🏎️", rocket: "🚀", castle: "🏰", yacht: "🛥️" };
const GIFT_NAMES = { rose: "Rose", heart: "Heart", gem: "Diamond", crown: "Crown", car: "Sports Car", rocket: "Rocket", castle: "Palace", yacht: "Yacht" };
function seedGiftCatalog(){ return Object.keys(GIFTS).map(function(id){ return { id: id, name: GIFT_NAMES[id] || id, price: GIFTS[id], enabled: true, icon: GIFT_ICONS[id] || "🎁", image: "" }; }); }
function loadGiftCatalog(){ try { const c = JSON.parse(fs.readFileSync(GIFT_CATALOG_FILE, "utf8")); if (Array.isArray(c) && c.length) return c; } catch (e) {} return seedGiftCatalog(); }
function saveGiftCatalog(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(GIFT_CATALOG_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("gift-catalog.json save nahi hua:", e.message); return false; } }
let giftCatalogCache = loadGiftCatalog();
if (!fs.existsSync(GIFT_CATALOG_FILE)) saveGiftCatalog(giftCatalogCache); // pehli dafa file bana dein taake backup mein aaye
function catalogGift(id){ if (typeof id !== "string") return null; const k = id.trim().toLowerCase(); return giftCatalogCache.find(function(g){ return g && String(g.id).toLowerCase() === k; }) || null; }
const DAILY_COINS = 500;
const BOOST_COST = 100; // v57: Boost my room — 100 coins = 10 minute
const BOOST_DURATION = 10 * 60 * 1000; // v57: Boost 10 minute chalta hai
const WELCOME_COINS = 5000; // v58: naya user — wallet mein shuru mein 5000 coins (pehle 1000 the)
// v12: gift tokens — /api/gift kamyab ho to ek token banta hai; socket "gift"
// handler sirf token dekh kar broadcast karta hai (bina payment ke nakli gift nahi).
const giftTokens = [];
// v66: gift history — Gifts sent tab (Live/Daily/Weekly/Monthly/Yearly) ke liye.
// Har paid gift log hota hai (sender, host, gift, value, time); gifts.json DATA_DIR mein save hota hai (blocks/reports jaisa pattern).
const GIFTS_FILE = path.join(DATA_DIR, "gifts.json");
function loadGiftLog(){
  try { const g = JSON.parse(fs.readFileSync(GIFTS_FILE, "utf8")); return Array.isArray(g) ? g : []; } catch (e) { return []; }
}
function saveGiftLog(list){
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(GIFTS_FILE, JSON.stringify(list)); return true; } catch (e) { console.error("gifts.json save nahi hua:", e.message); return false; }
}
let giftLogCache = loadGiftLog();
// v73: schedules (live schedule), lives history (past lives), DMs, wallet transactions.
const SCHEDULES_FILE = path.join(DATA_DIR, "schedules.json");
function loadSchedules(){ try { const s = JSON.parse(fs.readFileSync(SCHEDULES_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function saveSchedules(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(SCHEDULES_FILE, JSON.stringify(list)); return true; } catch (e) { console.error("schedules.json save nahi hua:", e.message); return false; } }
const LIVES_FILE = path.join(DATA_DIR, "lives.json");
function loadLives(){ try { const s = JSON.parse(fs.readFileSync(LIVES_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function saveLives(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(LIVES_FILE, JSON.stringify(list)); return true; } catch (e) { console.error("lives.json save nahi hua:", e.message); return false; } }
const DMS_FILE = path.join(DATA_DIR, "dms.json");
function loadDMs(){ try { const s = JSON.parse(fs.readFileSync(DMS_FILE, "utf8")); return (s && typeof s === "object" && !Array.isArray(s)) ? s : {}; } catch (e) { return {}; } }
function saveDMs(obj){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DMS_FILE, JSON.stringify(obj)); return true; } catch (e) { console.error("dms.json save nahi hua:", e.message); return false; } }
const TX_FILE = path.join(DATA_DIR, "transactions.json");
function loadTx(){ try { const s = JSON.parse(fs.readFileSync(TX_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function saveTx(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(TX_FILE, JSON.stringify(list)); return true; } catch (e) { console.error("transactions.json save nahi hua:", e.message); return false; } }
let txCache = loadTx();
// V94: transactions upgrade — har entry mein id, prev/new balance, status, idempotency key.
// Purani entries (id ke baghair) ko ek dafa migrate kar ke file save hoti hai — koi record delete nahi hota.
function txId(){ return "tx_" + Date.now().toString(36) + Math.floor(Math.random() * 100000).toString(36); }
(function migrateTx(){
  let changed = false;
  txCache.forEach(function(t){ if (!t) return; if (!t.id) { t.id = txId(); changed = true; } if (t.prevBalance === undefined) { t.prevBalance = null; changed = true; } if (t.newBalance === undefined) { t.newBalance = null; changed = true; } if (t.prevBeans === undefined) { t.prevBeans = null; changed = true; } if (t.newBeans === undefined) { t.newBeans = null; changed = true; } if (!t.status) { t.status = "completed"; changed = true; } }); // V100: purani rows mein prevBeans/newBeans null
  if (changed) saveTx(txCache);
})();
function logTx(user, type, amount, text, extra){ if (!user) return; extra = extra || {}; txCache.push({ id: txId(), user: user, type: type, amount: amount, text: text, time: Date.now(), prevBalance: (extra.prevBalance === undefined ? null : extra.prevBalance), newBalance: (extra.newBalance === undefined ? null : extra.newBalance), prevBeans: (extra.prevBeans === undefined ? null : extra.prevBeans), newBeans: (extra.newBeans === undefined ? null : extra.newBeans), status: "completed", key: typeof extra.key === "string" ? extra.key : "", to: typeof extra.to === "string" ? extra.to : "", gift: typeof extra.gift === "string" ? extra.gift : "" }); if (txCache.length > 5000) txCache.splice(0, txCache.length - 5000); saveTx(txCache); } // V100: gift_received ka asal faida beans hai — prevBeans/newBeans bhi log hon; V103: gift idempotency ke liye to/gift bhi
const COVER_DIR = path.join(DATA_DIR, "covers"); // v73: profile cover photos
// v73: support tickets (Help & Support).
const TICKETS_FILE = path.join(DATA_DIR, "tickets.json");
function loadTickets(){ try { const s = JSON.parse(fs.readFileSync(TICKETS_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function saveTickets(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(TICKETS_FILE, JSON.stringify(list)); return true; } catch (e) { console.error("tickets.json save nahi hua:", e.message); return false; } }
// v74: Daily Task claims — taskId + user + (date for daily tasks, "once" for milestones).
const DAILY_FILE = path.join(DATA_DIR, "daily.json");
function loadDaily(){ try { const s = JSON.parse(fs.readFileSync(DAILY_FILE, "utf8")); return (s && typeof s === "object" && !Array.isArray(s)) ? s : {}; } catch (e) { return {}; } }
function saveDaily(obj){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(DAILY_FILE, JSON.stringify(obj)); return true; } catch (e) { console.error("daily.json save nahi hua:", e.message); return false; } }
// v73: likesReceived — host ke total likes (profile stats). Debounced save (har like par file write na ho).
const likesDelta = {};
let likesFlushTimer = null;
function flushLikes(){
  likesFlushTimer = null;
  const names = Object.keys(likesDelta);
  if (!names.length) return;
  const users = loadUsers();
  let changed = false;
  names.forEach(function(n){
    const k = findUserKey(users, n);
    if (k) { normalizeUser(users[k], users); users[k].likesReceived = (users[k].likesReceived || 0) + (likesDelta[n] || 0); changed = true; }
    delete likesDelta[n];
  });
  if (changed) saveUsers(users);
}
function bumpLikesReceived(hostName){
  if (!hostName) return;
  likesDelta[hostName] = (likesDelta[hostName] || 0) + 1;
  if (!likesFlushTimer) likesFlushTimer = setTimeout(flushLikes, 5000);
}
function todayStr() { return new Date().toISOString().slice(0, 10); }
// v13: Har account ko Bigo jaisa number ID milta hai (9 digit) — naam nahi.
// Purane users ko pehli dafa milne par ID aur follow/location fields de dein.
function makeUserId(users) {
  // v76: ID number ho ya string (one-time change ke baad) — dono unique hone chahiye.
  const used = new Set(Object.values(users || {}).map((u) => u && u.id).filter((x) => x !== undefined && x !== null).map(String));
  let id = 0;
  do { id = 100000000 + Math.floor(Math.random() * 900000000); } while (used.has(String(id)));
  return id;
}
function normalizeUser(u, users) {
  if (!u || typeof u !== "object") return null;
  let changed = false;
  if (typeof u.coins !== "number") { u.coins = WELCOME_COINS; changed = true; }
  if (typeof u.beans !== "number") { u.beans = 0; changed = true; }
  if (typeof u.giftsReceived !== "number") { u.giftsReceived = 0; changed = true; }
  if (typeof u.lastClaim !== "string") { u.lastClaim = ""; changed = true; }
  if (typeof u.id !== "number" && typeof u.id !== "string") { u.id = makeUserId(users); changed = true; }
  if (typeof u.id === "string" && !u.id.trim()) { u.id = makeUserId(users); changed = true; }
  if (typeof u.displayName !== "string") { u.displayName = ""; changed = true; } // v76: display name (login name se alag, kabhi bhi badal sakta hai)
  if (typeof u.idChanged !== "boolean") { u.idChanged = false; changed = true; } // v76: User ID sirf EK dafa change ho sakta hai
  if (typeof u.banned !== "boolean") { u.banned = false; changed = true; } // v77: admin ban — banned account login nahi kar sakta
  if (typeof u.banReason !== "string") { u.banReason = ""; changed = true; } // V93: ban ki wajah
  if (typeof u.bannedBy !== "string") { u.bannedBy = ""; changed = true; } // V93: kis admin ne ban kiya
  if (typeof u.bannedAt !== "string") { u.bannedAt = ""; changed = true; } // V93: ban ki tareekh (ISO)
  if (!(u.banExpiresAt === null || typeof u.banExpiresAt === "string")) { u.banExpiresAt = null; changed = true; } // V93: temp ban ki expiry (ISO) ya null = permanent
  if (u.vip === undefined || (u.vip !== null && typeof u.vip !== "object")) { u.vip = null; changed = true; } // V94: VIP membership {planId, planName, since, expiresAt, grantedBy} ya null
  if (typeof u.email !== "string") { u.email = ""; changed = true; } // V76-new: login/recovery email (purane users ke liye khaali — data nahi mit-ta)
  if (typeof u.emailVerified !== "boolean") { u.emailVerified = false; changed = true; } // V76-new
  if (typeof u.dob !== "string") { u.dob = ""; changed = true; } // V76-new: date of birth (YYYY-MM-DD)
  if (typeof u.age !== "number") { u.age = 0; changed = true; } // V76-new: DOB se hisab shuda umar
  if (typeof u.authProvider !== "string") { u.authProvider = "legacy"; changed = true; } // V76-new: legacy | email | google
  if (!Array.isArray(u.followers)) { u.followers = []; changed = true; }
  if (!Array.isArray(u.following)) { u.following = []; changed = true; }
  if (typeof u.country !== "string") { u.country = ""; changed = true; }
  if (typeof u.city !== "string") { u.city = ""; changed = true; }
  if (typeof u.locationOn !== "boolean") { u.locationOn = false; changed = true; }
  if (typeof u.xp !== "number") { u.xp = 0; changed = true; }
  if (typeof u.livesHosted !== "number") { u.livesHosted = 0; changed = true; }
  if (typeof u.privateAccount !== "boolean") { u.privateAccount = false; changed = true; }
  if (typeof u.allowFollow !== "boolean") { u.allowFollow = true; changed = true; }
  if (typeof u.hideOnline !== "boolean") { u.hideOnline = false; changed = true; }
  if (typeof u.hideActive !== "boolean") { u.hideActive = false; changed = true; }
  if (typeof u.dndStrangers !== "boolean") { u.dndStrangers = false; changed = true; }
  if (typeof u.lastSeen !== "number") { u.lastSeen = 0; changed = true; }
  if (typeof u.bio !== "string") { u.bio = ""; changed = true; } // v73: profile bio
  if (typeof u.cover !== "string") { u.cover = ""; changed = true; } // v73: profile cover photo
  if (typeof u.likesReceived !== "number") { u.likesReceived = 0; changed = true; } // v73: total likes (profile stats)
  if (typeof u.activeBadge !== "string") { u.activeBadge = ""; changed = true; } // v73: profile par dikhane wala badge
  if (typeof u.deactivated !== "boolean") { u.deactivated = false; changed = true; } // v73: account deactivation
  if (typeof u.referredBy !== "string") { u.referredBy = ""; changed = true; } // v73: referral — kis ne invite kiya
  if (typeof u.refRewarded !== "boolean") { u.refRewarded = false; changed = true; } // v73: referral reward diya gaya ya nahi
  if (typeof u.lang !== "string") { u.lang = "en"; changed = true; } // v73: language setting
  if (typeof u.notifFollows !== "boolean") { u.notifFollows = true; changed = true; } // v73: notification settings
  if (typeof u.notifGifts !== "boolean") { u.notifGifts = true; changed = true; }
  if (typeof u.notifLikes !== "boolean") { u.notifLikes = true; changed = true; }
  if (typeof u.notifMessages !== "boolean") { u.notifMessages = true; changed = true; }
  if (typeof u.notifAnnouncements !== "boolean") { u.notifAnnouncements = true; changed = true; } // V96: admin announcements receive karein ya nahi (default ON)
  if (typeof u.soundOn !== "boolean") { u.soundOn = true; changed = true; } // v73: sound setting
  return changed ? u : null;
}
// V127 PROPOSED progression economics — Owner approval ke liye; final numbers abhi tay nahi.
// Pehle se tay shuda: User Level 100 XP = 1 level (v14), Room Level 100 EXP = 1 level (v55) — yahi numbers yahan darj hain, naye nahi.
// Gift XP rate (sender ko): floor(cost / 10), kam se kam 1 — pehle yahi rate RECEIVER ko milta tha (galat attribution); V127 mein sirf lene wala badla hai, rate nahi.
var PROGRESSION_CONFIG = {
  version: "v127-proposed",
  userLevel: { xpPerLevel: 100, giftXpPerCoins: 10, giftXpMin: 1, maxLevel: 100 },
  roomLevel: { expPerLevel: 100, joinExp: 10, chatExp: 5, likeExp: 1, perMinuteExp: 2 } // pehle jaisa (v55)
};
function giftSenderXp(cost){ return Math.max(PROGRESSION_CONFIG.userLevel.giftXpMin, Math.floor((cost || 0) / PROGRESSION_CONFIG.userLevel.giftXpPerCoins)); }
// v14: Level — har 100 XP par ek level, Level 1 se shuru, zyada se zyada 100.
function levelFor(xp) { return Math.min(100, Math.floor((xp || 0) / 100) + 1); }
function findUserKey(users, name) {
  if (!name) return undefined;
  const byKey = Object.keys(users).find((k) => k.toLowerCase() === String(name).toLowerCase());
  if (byKey) return byKey;
  // V100: one-time ID change ke baad login naye User ID se bhi ho — u.id bhi match karein (key match primary rehta hai)
  return Object.keys(users).find((k) => users[k] && users[k].id !== undefined && users[k].id !== null && String(users[k].id).toLowerCase() === String(name).toLowerCase());
}

// V76-new: Admin Panel — SIRF app owner (Younus). Admin auth ab username se nahi, admin session token se hoti hai
// (neeche requireAdminToken). APP_OWNER yahan sirf is liye hai ke owner ko ban nahi kiya ja sakta.
const APP_OWNER = "younus";

function loadUsers() {
  try {
    return JSON.parse(fs.readFileSync(USERS_FILE, "utf8"));
  } catch (e) {
    return {};
  }
}

function saveUsers(users) {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(USERS_FILE, JSON.stringify(users, null, 2));
    try { backupDatabase(); } catch (e) {} // V103 F5: boot ke baad bani pehli file bhi aaj ke backup mein aaye
    return true;
  } catch (e) {
    console.error("users.json save nahi hua:", e.message);
    return false;
  }
}

// v8: blocks + reports ki file handling — users.json wala hi pattern.
function loadBlocks() {
  try {
    const b = JSON.parse(fs.readFileSync(BLOCKS_FILE, "utf8"));
    return b && typeof b === "object" && !Array.isArray(b) ? b : {};
  } catch (e) {
    return {};
  }
}

function saveBlocks(blocks) {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(BLOCKS_FILE, JSON.stringify(blocks, null, 2));
    return true;
  } catch (e) {
    console.error("blocks.json save nahi hua:", e.message);
    return false;
  }
}

function loadReports() {
  try {
    const r = JSON.parse(fs.readFileSync(REPORTS_FILE, "utf8"));
    if (!Array.isArray(r)) return [];
    // V93: report lifecycle — purani reports mein status/review fields nahi hote;
    // pehli dafa parhte hi default dein aur save kar dein (koi data nahi mit-ta).
    let migrated = false;
    r.forEach(function(rep, i){
      if (!rep || typeof rep !== "object") return;
      if (!rep.status) { rep.status = "pending"; migrated = true; }
      if (!rep.id) { rep.id = "rep_legacy_" + i; migrated = true; }
      if (typeof rep.reviewedBy !== "string") { rep.reviewedBy = ""; migrated = true; }
      if (typeof rep.reviewedAt !== "string") { rep.reviewedAt = ""; migrated = true; }
      if (typeof rep.resolutionNote !== "string") { rep.resolutionNote = ""; migrated = true; }
      if (typeof rep.actionTaken !== "string") { rep.actionTaken = ""; migrated = true; }
    });
    if (migrated) saveReports(r);
    return r;
  } catch (e) {
    return [];
  }
}

function saveReports(reports) {
  try {
    fs.mkdirSync(DATA_DIR, { recursive: true });
    fs.writeFileSync(REPORTS_FILE, JSON.stringify(reports, null, 2));
    return true;
  } catch (e) {
    console.error("reports.json save nahi hua:", e.message);
    return false;
  }
}

// V93: Moderation audit log — moderation.json (DATA_DIR), append-only, cap 5000.
// Koi endpoint is log ki entries ko edit ya delete nahi karta.
const MODERATION_FILE = path.join(DATA_DIR, "moderation.json");
function loadModeration(){
  try { const m = JSON.parse(fs.readFileSync(MODERATION_FILE, "utf8")); return Array.isArray(m) ? m : []; } catch (e) { return []; }
}
function saveModeration(list){
  try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(MODERATION_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("moderation.json save nahi hua:", e.message); return false; }
}
function logModeration(action, by, target, targetType, reason, details){
  try {
    const logs = loadModeration();
    logs.push({ id: "mod_" + Date.now().toString(36) + Math.floor(Math.random() * 100000).toString(36), action: action, by: by || "", target: target || "", targetType: targetType || "user", reason: typeof reason === "string" ? reason : "", details: details && typeof details === "object" ? details : {}, time: new Date().toISOString() });
    if (logs.length > 5000) logs.splice(0, logs.length - 5000);
    return saveModeration(logs);
  } catch (e) { console.error("moderation log nahi hua:", e.message); return false; }
}

// V94: VIP Membership — pehle koi VIP system nahi tha (server mein "vip" ka ek bhi match nahi tha).
// VIP plans vip-plans.json mein; membership user record mein u.vip = {planId, planName, since, expiresAt, grantedBy}.
// VIP SIRF admin grant karta hai — koi real-money purchase / payment gateway nahi hai (user ke paas bank card nahi).
const VIP_PLANS_FILE = path.join(DATA_DIR, "vip-plans.json");
// V127: VIP 1-5 + SVIP 1-3 (PROPOSED tiers — Owner approval ke liye; price/duration/benefits final nahi).
// Legacy Silver/Gold (V94) waise ke waise rehte hain — maujooda VIP members ka record nahi badalta.
// Naye tiers: enabled:false + proposed:true — grant tab tak NAHI ho sakta jab tak Owner activate na kare
// (handleAdminVipGrant plan.enabled check karta hai + VIP_ACTIVATION_ENABLED gate). Koi purchase flow nahi.
var VIP_ACTIVATION_ENABLED = false; // V127: VIP/SVIP tiers GATED OFF — Owner approval ke baad hi enable hoga
function seedVipPlans(){ return [
  { id: "vip-silver", name: "VIP Silver", priceCoins: 5000, durationDays: 30, benefits: ["Silver VIP badge", "Priority in live rooms", "Exclusive profile frame"], badge: "🥈", badgeClass: "vip-legacy", kind: "vip", tier: 0, enabled: true },
  { id: "vip-gold", name: "VIP Gold", priceCoins: 15000, durationDays: 90, benefits: ["Gold VIP badge", "Priority in live rooms", "Exclusive profile frame", "Double daily reward", "Special gift effects"], badge: "👑", badgeClass: "vip-legacy", kind: "vip", tier: 0, enabled: true },
  { id: "vip-1", name: "VIP 1", priceCoins: 2000, durationDays: 30, benefits: ["Bronze VIP badge", "Priority in live rooms"], badge: "🥉", badgeClass: "vip-1", kind: "vip", tier: 1, enabled: false, proposed: true },
  { id: "vip-2", name: "VIP 2", priceCoins: 5000, durationDays: 30, benefits: ["Silver VIP badge", "Priority in live rooms", "Exclusive profile frame"], badge: "🥈", badgeClass: "vip-2", kind: "vip", tier: 2, enabled: false, proposed: true },
  { id: "vip-3", name: "VIP 3", priceCoins: 10000, durationDays: 60, benefits: ["Gold VIP badge", "Priority in live rooms", "Exclusive profile frame", "Double daily reward"], badge: "🥇", badgeClass: "vip-3", kind: "vip", tier: 3, enabled: false, proposed: true },
  { id: "vip-4", name: "VIP 4", priceCoins: 20000, durationDays: 90, benefits: ["Diamond VIP badge", "Priority in live rooms", "Exclusive profile frame", "Double daily reward", "Special gift effects"], badge: "💎", badgeClass: "vip-4", kind: "vip", tier: 4, enabled: false, proposed: true },
  { id: "vip-5", name: "VIP 5", priceCoins: 50000, durationDays: 180, benefits: ["Crown VIP badge", "Top priority in live rooms", "Exclusive profile frame", "Double daily reward", "Special gift effects", "VIP-only gifts"], badge: "👑", badgeClass: "vip-5", kind: "vip", tier: 5, enabled: false, proposed: true },
  { id: "svip-1", name: "SVIP 1", priceCoins: 80000, durationDays: 180, benefits: ["SVIP star badge", "Top priority in live rooms", "Exclusive SVIP frame", "Double daily reward", "Special gift effects", "VIP-only gifts"], badge: "🌟", badgeClass: "svip-1", kind: "svip", tier: 1, enabled: false, proposed: true },
  { id: "svip-2", name: "SVIP 2", priceCoins: 150000, durationDays: 365, benefits: ["SVIP trident badge", "Top priority in live rooms", "Exclusive SVIP frame", "Triple daily reward", "Special gift effects", "VIP-only gifts", "SVIP entry effect"], badge: "🔱", badgeClass: "svip-2", kind: "svip", tier: 2, enabled: false, proposed: true },
  { id: "svip-3", name: "SVIP 3", priceCoins: 300000, durationDays: 365, benefits: ["SVIP dragon badge", "Top priority in live rooms", "Exclusive SVIP frame", "Triple daily reward", "Special gift effects", "VIP-only gifts", "SVIP entry effect", "Host spotlight"], badge: "🐉", badgeClass: "svip-3", kind: "svip", tier: 3, enabled: false, proposed: true }
]; }
function loadVipPlans(){ try { const p = JSON.parse(fs.readFileSync(VIP_PLANS_FILE, "utf8")); if (Array.isArray(p)) return p; } catch (e) {} return seedVipPlans(); }
function saveVipPlans(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(VIP_PLANS_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("vip-plans.json save nahi hua:", e.message); return false; } }
let vipPlansCache = loadVipPlans();
if (!fs.existsSync(VIP_PLANS_FILE)) saveVipPlans(vipPlansCache); // pehli dafa file bana dein taake backup mein aaye
// V127 migration: purani vip-plans.json (sirf Silver/Gold) mein naye tiers shamil karein — maujooda plans ko chhedein nahi.
(function mergeVipTiers(){ var changed = false; seedVipPlans().forEach(function(sp){ var has = vipPlansCache.some(function(p){ return p && String(p.id) === String(sp.id); }); if (!has) { vipPlansCache.push(sp); changed = true; } }); if (changed) saveVipPlans(vipPlansCache); })();
function vipStatus(u){ // V94: active = expiresAt future mein; expired = record rehta hai (history), koi benefit nahi
  if (!u || !u.vip || typeof u.vip !== "object") return { status: "none", planId: "", planName: "", since: "", expiresAt: "" };
  const exp = new Date(u.vip.expiresAt || "").getTime();
  const active = Number.isFinite(exp) && Date.now() < exp;
  const plan = (typeof vipPlansCache !== "undefined" && Array.isArray(vipPlansCache)) ? vipPlansCache.find(function(p){ return p && String(p.id) === String(u.vip.planId || ""); }) : null; // V127: tier badge info
  return { status: active ? "active" : "expired", planId: u.vip.planId || "", planName: u.vip.planName || "", since: u.vip.since || "", expiresAt: u.vip.expiresAt || "",
    badge: plan ? (plan.badge || "👑") : "👑", badgeClass: plan ? (plan.badgeClass || "vip") : "vip", kind: plan ? (plan.kind || "vip") : "vip", tier: plan ? (plan.tier || 0) : 0 };
}


// ===== V97: App Settings & Control Center — ASAL backend (koi fake data nahi) =====
// Teen NAYE stores (DATA_DIR, backup mein bhi — neeche backup list dekhein):
// app-settings.json (general/maintenance/version/features/support), legal.json
// (4 docs + revisions), settings-log.json (append-only activity log, cap 5000).
// Atomicity = Node single-threaded synchronous load-mutate-save per request (koi alag lock nahi).
const APP_SETTINGS_FILE = path.join(DATA_DIR, "app-settings.json");
const LEGAL_FILE = path.join(DATA_DIR, "legal.json");
const SETTINGS_LOG_FILE = path.join(DATA_DIR, "settings-log.json");
const FEATURE_KEYS = ["liveStreaming", "publicChat", "privateChat", "gifts", "vip", "profile", "follow", "notifications"];
const LEGAL_TYPES = ["privacy", "terms", "guidelines", "safety"];
const PRIVACY_SEED = "Chai Live stores your account name, a scrambled password, your coins, beans, gifts, followers and level on the app server so your account survives restarts. Your location (city and country) is saved ONLY when you turn Location on yourself, and it is hidden again when you turn it off. A private account hides your location and your followers / following lists from other users. Blocked users can't send you chat messages or join your live. Reports are used only to keep the app safe. Your live video is never recorded or saved on the server.";
const TERMS_SEED = "By using Chai Live you agree to be kind and respectful in live rooms and chat. You must not share hateful, violent or sexual content, spam, or anyone else's private information. Gifts and coins are virtual items for fun — they have no cash value and cannot be withdrawn. Live video is never recorded by the app. Breaking these terms can lead to your account being blocked. Chai Live may update these terms at any time.";
const GUIDELINES_SEED = "Chai Live is a friendly community. Be kind to hosts and guests. No hate speech, no harassment, no spam, no adult content, and no sharing of personal information (phone numbers, addresses, passwords). Respect the host's room rules. If you see something wrong, report it from the user's profile. Repeated violations lead to blocks.";
function defaultAppSettings(){
  const feats = {}; FEATURE_KEYS.forEach(function(k){ feats[k] = true; });
  return {
    general: { appName: "Chai Live", description: "", logoUrl: "", supportEmail: "", website: "", socials: { facebook: "", instagram: "", youtube: "", tiktok: "" } },
    maintenance: { enabled: false, message: "Chai Live is under maintenance. Please try again soon.", startAt: null, endAt: null, tz: "" },
    version: { latest: "v96", minimum: "v90", announcement: "", updateUrl: "", forceUpdate: false },
    features: feats,
    support: { supportEmail: "", helpCenterUrl: "", reportContact: "", socials: { facebook: "", instagram: "", youtube: "", tiktok: "" }, faq: [
      { q: "How do I go live?", a: "Tap Go Live in the bottom bar, write a title, choose a mode (Multi-guest, LIVE or Audio) and tap Go Live. Your room appears in everyone's Home feed." },
      { q: "How do I earn coins?", a: "You get 500 free coins every day from your Profile (Daily Task / Recharge). New accounts start with 5,000 coins." },
      { q: "How do gifts and beans work?", a: "Send gifts in a live room with coins. The host earns beans equal to the gift value, plus XP." },
      { q: "Why can't I hear a guest?", a: "Check that your mic is on and the guest's mic is on. If a guest is muted by the host, they cannot unmute themselves." },
      { q: "How do I change my photo?", a: "Tap the camera button on your profile picture, or Edit Profile → Change Photo." },
      { q: "How do I report someone?", a: "Open their profile → Report, or use Settings → Reports to see reports you sent." }
    ] }
  };
}
function loadAppSettings(){ try { const o = JSON.parse(fs.readFileSync(APP_SETTINGS_FILE, "utf8")); if (o && typeof o === "object") { const d = defaultAppSettings(); ["general", "maintenance", "version", "features", "support"].forEach(function(sec){ if (o[sec] && typeof o[sec] === "object") { Object.keys(d[sec]).forEach(function(k){ if (o[sec][k] !== undefined) d[sec][k] = o[sec][k]; }); } }); if (o.general && o.general.socials) d.general.socials = Object.assign(d.general.socials, o.general.socials); if (o.support && o.support.socials) d.support.socials = Object.assign(d.support.socials, o.support.socials); return d; } } catch (e) {} return defaultAppSettings(); }
function saveAppSettings(obj){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(APP_SETTINGS_FILE, JSON.stringify(obj, null, 2)); return true; } catch (e) { console.error("app-settings.json save nahi hua:", e.message); return false; } }
let appSettingsCache = loadAppSettings();
if (!fs.existsSync(APP_SETTINGS_FILE)) saveAppSettings(appSettingsCache);
function seedLegal(){
  const now = new Date().toISOString();
  function doc(text){ return { current: { text: text, version: 1, publishedAt: now, publishedBy: "system (seeded from the app's existing policy text)" }, revisions: [{ version: 1, text: text, publishedAt: now, publishedBy: "system (seeded from the app's existing policy text)" }] }; }
  return { privacy: doc(PRIVACY_SEED), terms: doc(TERMS_SEED), guidelines: doc(GUIDELINES_SEED), safety: doc(GUIDELINES_SEED) };
}
function loadLegal(){ try { const o = JSON.parse(fs.readFileSync(LEGAL_FILE, "utf8")); if (o && typeof o === "object" && o.privacy && o.terms && o.guidelines && o.safety) return o; } catch (e) {} return seedLegal(); }
function saveLegal(obj){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(LEGAL_FILE, JSON.stringify(obj, null, 2)); return true; } catch (e) { console.error("legal.json save nahi hua:", e.message); return false; } }
let legalCache = loadLegal();
if (!fs.existsSync(LEGAL_FILE)) saveLegal(legalCache);
function loadSettingsLog(){ try { const l = JSON.parse(fs.readFileSync(SETTINGS_LOG_FILE, "utf8")); return Array.isArray(l) ? l : []; } catch (e) { return []; } }
function saveSettingsLog(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(SETTINGS_LOG_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("settings-log.json save nahi hua:", e.message); return false; } }
function logSettingChange(setting, prevValue, newValue, by, result){
  try {
    const logs = loadSettingsLog();
    logs.push({ id: "setlog_" + Date.now().toString(36) + Math.floor(Math.random() * 100000).toString(36), setting: setting, prevValue: (prevValue === undefined ? null : prevValue), newValue: (newValue === undefined ? null : newValue), by: by || "", time: new Date().toISOString(), result: result });
    if (logs.length > 5000) logs.splice(0, logs.length - 5000);
    return saveSettingsLog(logs);
  } catch (e) { console.error("settings log nahi hua:", e.message); return false; }
}
// --- V97 helpers ---
function parseVersionNum(v){ if (typeof v !== "string") return null; const m = v.trim().match(/^v?(\d+)$/i); if (!m) return null; const n = parseInt(m[1], 10); return Number.isFinite(n) ? n : null; }
function maintenanceActive(){ const m = appSettingsCache.maintenance || {}; if (!m.enabled) return false; const now = Date.now(); if (m.startAt) { const st = new Date(m.startAt).getTime(); if (!Number.isFinite(st) || now < st) return false; } if (m.endAt) { const en = new Date(m.endAt).getTime(); if (!Number.isFinite(en) || now > en) return false; } return true; }
function maintenanceInfo(){ const m = appSettingsCache.maintenance || {}; return { enabled: !!m.enabled, message: m.message || "", startAt: m.startAt || null, endAt: m.endAt || null, activeNow: maintenanceActive() }; }
function isOwnerKey(users, key){ if (!key) return false; if (String(key).toLowerCase() === APP_OWNER) return true; const u = users && users[key]; return !!(u && typeof u.email === "string" && u.email.toLowerCase() === OWNER_EMAIL); }
function maintenanceBlockFor(users, key){ if (!maintenanceActive()) return null; if (isOwnerKey(users, key)) return null; return (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon."; }
function featureOn(name){ return !!(appSettingsCache.features && appSettingsCache.features[name] !== false); }
function isHttpsUrl(v){ return typeof v === "string" && /^https:\/\/[^\s/$.?#].[^\s]*$/i.test(v.trim()); }
function isDataImage(v){ return typeof v === "string" && v.indexOf("data:image/") === 0 && v.length <= 200000; }
function isValidIanaTz(tz){ if (!tz) return true; try { Intl.DateTimeFormat(undefined, { timeZone: tz }); return true; } catch (e) { return false; } }
function sanitizeLegalHtml(text){
  let t = String(text || "");
  t = t.replace(/<script[\s\S]*?<\/script\s*>/gi, "");
  t = t.replace(/<style[\s\S]*?<\/style\s*>/gi, "");
  t = t.replace(/\son\w+\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, "");
  t = t.replace(/javascript\s*:/gi, "");
  const allowed = { b: 1, i: 1, u: 1, p: 1, br: 1, ul: 1, ol: 1, li: 1, strong: 1, em: 1 };
  t = t.replace(/<\/?([a-zA-Z][a-zA-Z0-9]*)[^>]*>/g, function(m, tag){ const k = tag.toLowerCase(); if (!allowed[k]) return ""; return (m.charAt(1) === "/" ? "</" + k + ">" : (k === "br" ? "<br>" : "<" + k + ">")); });
  return t;
}
function validateSettingsSection(section, values){
  if (!values || typeof values !== "object" || Array.isArray(values)) return "Invalid values.";
  const v = values;
  function badEmail(x){ return x !== "" && !isValidEmail(x); }
  function badUrl(x){ return x !== "" && !isHttpsUrl(x); }
  if (section === "general") {
    if (v.appName !== undefined && (typeof v.appName !== "string" || v.appName.trim().length < 1 || v.appName.trim().length > 60)) return "App name must be 1–60 characters.";
    if (v.description !== undefined && (typeof v.description !== "string" || v.description.length > 300)) return "Description must be 300 characters or less.";
    if (v.logoUrl !== undefined && v.logoUrl !== "" && !(isDataImage(v.logoUrl) || isHttpsUrl(v.logoUrl))) return "Logo must be an image under 200KB or an https:// URL.";
    if (v.supportEmail !== undefined && badEmail(v.supportEmail)) return "Support email is not a valid email address.";
    if (v.website !== undefined && badUrl(v.website)) return "Website must be an https:// URL.";
    if (v.socials !== undefined) { if (typeof v.socials !== "object" || Array.isArray(v.socials)) return "Social links are invalid."; const keys = Object.keys(v.socials); if (keys.some(function(k){ return ["facebook", "instagram", "youtube", "tiktok"].indexOf(k) === -1; })) return "Unknown social link."; if (keys.some(function(k){ return badUrl(v.socials[k]); })) return "Social links must be https:// URLs."; }
  } else if (section === "maintenance") {
    if (v.message !== undefined && (typeof v.message !== "string" || v.message.length > 500)) return "Maintenance message must be 500 characters or less.";
    if (v.startAt !== undefined && v.startAt !== null && v.startAt !== "" && !Number.isFinite(new Date(v.startAt).getTime())) return "Start time is not a valid date.";
    if (v.endAt !== undefined && v.endAt !== null && v.endAt !== "" && !Number.isFinite(new Date(v.endAt).getTime())) return "End time is not a valid date.";
    const st = (v.startAt !== undefined ? v.startAt : appSettingsCache.maintenance.startAt); const en = (v.endAt !== undefined ? v.endAt : appSettingsCache.maintenance.endAt);
    if (st && en && new Date(en).getTime() <= new Date(st).getTime()) return "End time must be after the start time.";
    if (v.tz !== undefined && typeof v.tz === "string" && !isValidIanaTz(v.tz)) return "Timezone is not a valid IANA name.";
    if (v.enabled !== undefined && typeof v.enabled !== "boolean") return "Maintenance enabled must be true or false.";
  } else if (section === "version") {
    const latest = (v.latest !== undefined ? v.latest : appSettingsCache.version.latest);
    const minimum = (v.minimum !== undefined ? v.minimum : appSettingsCache.version.minimum);
    if (v.latest !== undefined && parseVersionNum(v.latest) === null) return "Latest version must look like v97 (a number with an optional v).";
    if (v.minimum !== undefined && parseVersionNum(v.minimum) === null) return "Minimum version must look like v90 (a number with an optional v).";
    if (parseVersionNum(minimum) > parseVersionNum(latest)) return "Minimum version cannot be greater than the latest version.";
    if (v.updateUrl !== undefined && v.updateUrl !== "" && !isHttpsUrl(v.updateUrl)) return "Update URL must be an https:// URL.";
    if (v.announcement !== undefined && (typeof v.announcement !== "string" || v.announcement.length > 500)) return "Announcement must be 500 characters or less.";
    if (v.forceUpdate !== undefined && typeof v.forceUpdate !== "boolean") return "Force update must be true or false.";
  } else if (section === "features") {
    const keys = Object.keys(v);
    if (keys.some(function(k){ return FEATURE_KEYS.indexOf(k) === -1; })) return "Unknown feature flag.";
    if (keys.some(function(k){ return typeof v[k] !== "boolean"; })) return "Feature flags must be true or false.";
  } else if (section === "support") {
    if (v.supportEmail !== undefined && badEmail(v.supportEmail)) return "Support email is not a valid email address.";
    if (v.helpCenterUrl !== undefined && badUrl(v.helpCenterUrl)) return "Help Center URL must be an https:// URL.";
    if (v.reportContact !== undefined && v.reportContact !== "" && !(isValidEmail(v.reportContact) || isHttpsUrl(v.reportContact))) return "Report contact must be a valid email or an https:// URL.";
    if (v.socials !== undefined) { if (typeof v.socials !== "object" || Array.isArray(v.socials)) return "Social links are invalid."; const keys = Object.keys(v.socials); if (keys.some(function(k){ return ["facebook", "instagram", "youtube", "tiktok"].indexOf(k) === -1; })) return "Unknown social link."; if (keys.some(function(k){ return badUrl(v.socials[k]); })) return "Social links must be https:// URLs."; }
    if (v.faq !== undefined) { if (!Array.isArray(v.faq) || v.faq.length > 50) return "FAQ list is invalid."; for (let i = 0; i < v.faq.length; i++) { const f = v.faq[i]; if (!f || typeof f.q !== "string" || f.q.trim().length < 1 || f.q.length > 200) return "Each FAQ question must be 1–200 characters."; if (typeof f.a !== "string" || f.a.trim().length < 1 || f.a.length > 1000) return "Each FAQ answer must be 1–1000 characters."; } }
  } else return "Unknown settings section.";
  return null;
}
function publicAppConfig(){
  const s = appSettingsCache;
  return { appName: s.general.appName, description: s.general.description, logoUrl: s.general.logoUrl, supportEmail: s.general.supportEmail, website: s.general.website, socials: s.general.socials, helpCenterUrl: s.support.helpCenterUrl, reportContact: s.support.reportContact, supportSocials: s.support.socials, faq: s.support.faq, googleConfigured: !!GOOGLE_CLIENT_ID, maintenance: maintenanceInfo(), version: { latest: s.version.latest, minimum: s.version.minimum, announcement: s.version.announcement, updateUrl: s.version.updateUrl, forceUpdate: !!s.version.forceUpdate }, features: s.features, firebase: firebaseWebConfig() }; // V99: public web config only — service account kabhi nahi; V100: googleConfigured flag
}
function handleAppConfig(req, res){ sendJSON(res, 200, { ok: true, config: publicAppConfig() }); }
function handleGetLegal(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const type = (new URLSearchParams(q).get("type") || "").trim().toLowerCase();
  if (LEGAL_TYPES.indexOf(type) === -1) return sendJSON(res, 400, { ok: false, error: "Unknown document type. Use privacy, terms, guidelines or safety." });
  const d = legalCache[type];
  sendJSON(res, 200, { ok: true, type: type, text: d.current.text, version: d.current.version, publishedAt: d.current.publishedAt });
}
function handleVersionCheck(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const clientRaw = (new URLSearchParams(q).get("v") || "").trim();
  const client = parseVersionNum(clientRaw);
  if (client === null) return sendJSON(res, 400, { ok: false, error: "Client version must look like v97." });
  const latest = parseVersionNum(appSettingsCache.version.latest);
  const minimum = parseVersionNum(appSettingsCache.version.minimum);
  const updateAvailable = client < latest;
  const updateRequired = !!(appSettingsCache.version.forceUpdate && client < minimum);
  sendJSON(res, 200, { ok: true, latest: appSettingsCache.version.latest, minimum: appSettingsCache.version.minimum, announcement: appSettingsCache.version.announcement, updateUrl: appSettingsCache.version.updateUrl, forceUpdate: !!appSettingsCache.version.forceUpdate, clientVersion: clientRaw, updateAvailable: updateAvailable, updateRequired: updateRequired });
}
function handleAdminSettingsGet(req, res){
  if (!requireAdminToken(req, null, res)) return;
  sendJSON(res, 200, { ok: true, settings: appSettingsCache });
}
function handleAdminSettingsSave(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const section = typeof data.section === "string" ? data.section.trim() : "";
  const values = data.values;
  if (["general", "maintenance", "version", "features", "support"].indexOf(section) === -1) return sendJSON(res, 400, { ok: false, error: "Unknown settings section." });
  const err = validateSettingsSection(section, values);
  if (err) {
    if (values && typeof values === "object") Object.keys(values).forEach(function(k){ logSettingChange(section + "." + k, appSettingsCache[section] ? appSettingsCache[section][k] : null, values[k], session.email, "failed: " + err); });
    else logSettingChange(section, null, null, session.email, "failed: " + err);
    return sendJSON(res, 400, { ok: false, error: err });
  }
  const prev = JSON.parse(JSON.stringify(appSettingsCache[section]));
  Object.keys(values).forEach(function(k){
    if (k === "socials" && typeof values[k] === "object") appSettingsCache[section][k] = Object.assign({}, appSettingsCache[section][k] || {}, values[k]);
    else appSettingsCache[section][k] = values[k];
  });
  // V100: support email do jagah likhi hai (general.supportEmail parhta hai, Support tab support.supportEmail save karta hai) — dono taraf mirror karein
  if (section === "support" && values.supportEmail !== undefined) appSettingsCache.general.supportEmail = values.supportEmail;
  if (section === "general" && values.supportEmail !== undefined) appSettingsCache.support.supportEmail = values.supportEmail;
  if (!saveAppSettings(appSettingsCache)) { appSettingsCache[section] = prev; return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." }); }
  Object.keys(values).forEach(function(k){
    const oldV = (k === "socials") ? prev[k] : prev[k];
    const newV = appSettingsCache[section][k];
    if (JSON.stringify(oldV) !== JSON.stringify(newV)) logSettingChange(section + "." + k, oldV, newV, session.email, "saved");
  });
  sendJSON(res, 200, { ok: true, settings: appSettingsCache });
}
function handleAdminSettingsLog(req, res){
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const setting = (params.get("setting") || "").trim().toLowerCase();
  const admin = (params.get("admin") || "").trim().toLowerCase();
  const date = (params.get("date") || "").trim();
  let limit = parseInt(params.get("limit") || "50", 10); if (!Number.isFinite(limit) || limit < 1) limit = 50; if (limit > 200) limit = 200;
  let offset = parseInt(params.get("offset") || "0", 10); if (!Number.isFinite(offset) || offset < 0) offset = 0;
  let list = loadSettingsLog().slice().reverse();
  if (setting) list = list.filter(function(x){ return x && String(x.setting || "").toLowerCase().indexOf(setting) !== -1; });
  if (admin) list = list.filter(function(x){ return x && String(x.by || "").toLowerCase().indexOf(admin) !== -1; });
  if (date) list = list.filter(function(x){ return x && String(x.time || "").slice(0, 10) === date; });
  sendJSON(res, 200, { ok: true, log: list.slice(offset, offset + limit), total: list.length });
}
function handleAdminLegalGet(req, res){
  if (!requireAdminToken(req, null, res)) return;
  const docs = {};
  LEGAL_TYPES.forEach(function(t){ docs[t] = { current: legalCache[t].current, revisions: legalCache[t].revisions.slice().reverse() }; });
  sendJSON(res, 200, { ok: true, docs: docs });
}
function handleAdminLegalSave(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const type = typeof data.type === "string" ? data.type.trim().toLowerCase() : "";
  const raw = typeof data.text === "string" ? data.text : "";
  if (LEGAL_TYPES.indexOf(type) === -1) return sendJSON(res, 400, { ok: false, error: "Unknown document type." });
  if (raw.trim().length < 1 || raw.length > 20000) return sendJSON(res, 400, { ok: false, error: "Legal text must be 1–20,000 characters." });
  const clean = sanitizeLegalHtml(raw).trim();
  if (!clean) return sendJSON(res, 400, { ok: false, error: "Legal text is empty after cleaning." });
  const doc = legalCache[type];
  const version = (doc.current.version || 1) + 1;
  const now = new Date().toISOString();
  const entry = { version: version, text: clean, publishedAt: now, publishedBy: session.email };
  doc.current = entry;
  doc.revisions.push(entry);
  if (!saveLegal(legalCache)) { doc.revisions.pop(); doc.current = doc.revisions[doc.revisions.length - 1]; return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." }); }
  logSettingChange("legal." + type, version - 1, version, session.email, "saved");
  sendJSON(res, 200, { ok: true, type: type, current: entry, revisions: doc.revisions.slice().reverse() });
}

// ===== V96: Notifications & Announcements — ASAL in-app system (push NAHI hai) =====
// Push notifications configure nahi hain aur V96 mein deliver nahi hoti (koi FCM/VAPID/
// device-token infra maujood nahi — README mein "What push needs" dekhein). Ye system
// in-app announcements bhejta hai: campaign (notifications.json) + per-user inbox
// entries (notification-inbox.json). Dono files NAYI hain, backup list mein hain, cap 5000.
const NOTIFICATIONS_FILE = path.join(DATA_DIR, "notifications.json");
const NOTIF_INBOX_FILE = path.join(DATA_DIR, "notification-inbox.json");
function loadNotifCampaigns(){ try { const s = JSON.parse(fs.readFileSync(NOTIFICATIONS_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function saveNotifCampaigns(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(NOTIFICATIONS_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("notifications.json save nahi hua:", e.message); return false; } }
function loadNotifInbox(){ try { const s = JSON.parse(fs.readFileSync(NOTIF_INBOX_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function saveNotifInbox(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(NOTIF_INBOX_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("notification-inbox.json save nahi hua:", e.message); return false; } }
let notifCampaignsCache = loadNotifCampaigns();
let notifInboxCache = loadNotifInbox();
if (!fs.existsSync(NOTIFICATIONS_FILE)) saveNotifCampaigns(notifCampaignsCache);
if (!fs.existsSync(NOTIF_INBOX_FILE)) saveNotifInbox(notifInboxCache);
function ntfId(){ return "ntf_" + Date.now().toString(36) + Math.floor(Math.random() * 100000).toString(36); }
function ntfiId(){ return "ntfi_" + Date.now().toString(36) + Math.floor(Math.random() * 100000).toString(36); }
const NOTIF_CATEGORIES = { general: "General Announcement", update: "App Update", maintenance: "Maintenance", gifts: "Gifts", vip: "VIP Offers", events: "Events", important: "Important Notice" };
const NOTIF_ACTIVE_DAYS = 30; // "active user" = aakhri 30 din mein lastSeen
function isValidNotifLink(link){
  if (!link) return true;
  if (typeof link !== "string") return false;
  const l = link.trim();
  if (!l) return true;
  if (l.charAt(0) === "#") return true; // in-app route (#home, #profile, ...)
  if (l.indexOf("chai-live://") === 0) return true;
  if (l.indexOf("https://") === 0) return true;
  return false; // javascript:, data:, http:, ftp: waghera sab reject
}
function isValidNotifImage(img){
  if (!img) return true;
  if (typeof img !== "string") return false;
  const s = img.trim();
  if (!s) return true;
  if (s.indexOf("https://") === 0) return true;
  // V100: sirf JPEG/PNG data URL — SVG (script le ja sakta hai) aur baaki types band; bytes bhi check karein
  if (s.indexOf("data:image/jpeg;base64,") === 0 || s.indexOf("data:image/png;base64,") === 0) {
    if (s.length > 200 * 1024) return false;
    try {
      const b64 = s.split(",")[1] || "";
      const buf = Buffer.from(b64, "base64");
      return isRealImage(buf, s.indexOf("data:image/png;") === 0 ? "png" : "jpeg");
    } catch (e) { return false; }
  }
  return false;
}
function validateNotifContent(d){
  const title = typeof d.title === "string" ? d.title.trim() : "";
  const message = typeof d.message === "string" ? d.message.trim() : "";
  if (!title) return "Please enter a notification title.";
  if (title.length > 100) return "Title must be 100 characters or less.";
  if (!message) return "Please enter a notification message.";
  if (message.length > 500) return "Message must be 500 characters or less.";
  if (!d.category || !NOTIF_CATEGORIES[d.category]) return "Please choose a valid category.";
  if (d.actionLink !== undefined && d.actionLink !== null && String(d.actionLink).trim() && !isValidNotifLink(String(d.actionLink))) return "Destination link must be an https:// link, an in-app #route, or a chai-live:// link.";
  if (d.actionLabel !== undefined && d.actionLabel !== null && String(d.actionLabel).length > 30) return "Action button label must be 30 characters or less.";
  if (d.image !== undefined && d.image !== null && String(d.image).trim() && !isValidNotifImage(String(d.image))) return "Image must be an https:// URL or an image upload up to 200KB.";
  return "";
}
// V96: audience resolution — preview AUR send dono ke liye EK hi function (single source of truth).
// Hamesha banned + deactivated + opted-out (notifAnnouncements === false) users ko nikaalta hai.
function resolveNotificationAudience(audience, users){
  users = users || loadUsers();
  const all = Object.keys(users).filter(function(k){ return users[k] && typeof users[k] === "object"; });
  const totalUsers = all.length;
  const type = (audience && audience.type) || "all";
  let levelMin = audience ? parseInt(audience.levelMin, 10) : NaN;
  let levelMax = audience ? parseInt(audience.levelMax, 10) : NaN;
  if (!Number.isFinite(levelMin)) levelMin = 1;
  if (!Number.isFinite(levelMax)) levelMax = 100;
  const now = Date.now();
  const activeCutoff = now - NOTIF_ACTIVE_DAYS * 24 * 3600 * 1000;
  let candidates = [];
  let unresolved = [];
  if (type === "specific") {
    const ids = Array.isArray(audience.ids) ? audience.ids : [];
    ids.forEach(function(raw){
      const q = String(raw || "").trim();
      if (!q) return;
      let key = findUserKey(users, q);
      if (!key) key = Object.keys(users).find(function(k){ return users[k] && String(users[k].id) === q; }) || null;
      if (key) candidates.push(key);
      else unresolved.push(q);
    });
    candidates = candidates.filter(function(v, i, a){ return a.indexOf(v) === i; }); // duplicate IDs ek dafa
  } else {
    candidates = all.filter(function(k){
      const u = users[k];
      if (type === "active") return (typeof u.lastSeen === "number" && u.lastSeen > 0 && u.lastSeen >= activeCutoff);
      if (type === "inactive") return !(typeof u.lastSeen === "number" && u.lastSeen > 0 && u.lastSeen >= activeCutoff);
      if (type === "vip") return vipStatus(u).status === "active";
      if (type === "non-vip") return vipStatus(u).status !== "active";
      if (type === "level") { const lv = levelFor(u.xp || 0); return lv >= levelMin && lv <= levelMax; }
      return true; // "all"
    });
  }
  let skippedBanned = 0, skippedOptOut = 0, skippedDeactivated = 0;
  const recipients = [];
  candidates.forEach(function(k){
    const u = users[k];
    if (!u) return;
    if (u.banned) { skippedBanned++; return; }
    if (u.deactivated) { skippedDeactivated++; return; }
    if (u.notifAnnouncements === false) { skippedOptOut++; return; }
    recipients.push(k);
  });
  return { recipients: recipients, skippedBanned: skippedBanned, skippedOptOut: skippedOptOut, skippedDeactivated: skippedDeactivated, totalUsers: totalUsers, unresolved: unresolved };
}
// V96: campaign deliver karein — idempotent (campaignId+user ki entry pehle se ho to dobara nahi likhte).
// Recipients 100 ke chunks mein likhe jate hain (har chunk par ek save) taake bulk send app ko block na kare.
async function deliverNotificationCampaign(camp){
  if (!camp || !camp.id) return null;
  const users = loadUsers();
  const res = resolveNotificationAudience(camp.audience, users);
  const delivery = camp.delivery || "inapp"; // V99: inapp | push | both (default inapp — purani campaigns)
  const wantInApp = delivery === "inapp" || delivery === "both";
  const wantPush = (delivery === "push" || delivery === "both") && pushConfigured();
  // (a) In-app block — V96 jaisa hi, sirf tab chalta hai jab delivery mein in-app ho.
  let deliveredInApp = 0;
  if (wantInApp) {
    const have = {};
    notifInboxCache.forEach(function(e){ if (e && e.campaignId === camp.id) have[String(e.user).toLowerCase()] = true; });
    const missing = res.recipients.filter(function(k){ return !have[k.toLowerCase()]; });
    const CHUNK = 100;
    for (let i = 0; i < missing.length; i += CHUNK) {
      const chunk = missing.slice(i, i + CHUNK);
      chunk.forEach(function(k){
        notifInboxCache.push({ id: ntfiId(), campaignId: camp.id, user: k, title: camp.title, message: camp.message, category: camp.category, image: camp.image || "", actionLabel: camp.actionLabel || "", actionLink: camp.actionLink || "", status: "sent", createdAt: Date.now(), readAt: null });
      });
      if (notifInboxCache.length > 5000) notifInboxCache.splice(0, notifInboxCache.length - 5000);
      saveNotifInbox(notifInboxCache);
    }
    deliveredInApp = res.recipients.length; // jo recipients resolve hue, sab ko entry mili (missing + pehle wali)
  }
  // (b) Push block — V99, ALAG try/catch: push fail ho to in-app kabhi nahi tootta.
  let pushEligible = 0, pushInvalidRemoved = 0;
  let pushFailedTokens = [];
  if (wantPush) {
    try {
      const allTokens = pushTokensForUsers(res.recipients);
      pushEligible = allTokens.length;
      const alreadySent = {};
      (camp.pushSentTokens || []).forEach(function(t){ alreadySent[t] = true; });
      const toSend = allTokens.map(function(t){ return t.token; }).filter(function(t){ return !alreadySent[t]; });
      const pr = await sendPushMulticast(toSend, camp);
      (pr.sentTokens || []).forEach(function(t){ if (!alreadySent[t]) { (camp.pushSentTokens = camp.pushSentTokens || []).push(t); alreadySent[t] = true; } });
      pushFailedTokens = pr.failedTokens || [];
      pushInvalidRemoved = pr.invalidRemoved || 0;
    } catch (e) { console.error("V99: push block failed (in-app safe):", e.message); }
  }
  const pushSentTotal = (camp.pushSentTokens || []).length;
  camp.pushEligible = pushEligible;
  camp.pushSent = pushSentTotal;
  camp.pushFailed = pushFailedTokens.length;
  camp.pushFailedTokens = pushFailedTokens;
  camp.pushInvalidRemoved = (camp.pushInvalidRemoved || 0) + pushInvalidRemoved;
  const failed = res.unresolved.length;
  camp.recipientCount = res.recipients.length;
  camp.deliveredCount = deliveredInApp;
  camp.failedCount = failed;
  camp.skippedBanned = res.skippedBanned;
  camp.skippedOptOut = res.skippedOptOut;
  camp.skippedDeactivated = res.skippedDeactivated;
  camp.sentAt = new Date().toISOString();
  if (delivery === "inapp") { // V96 semantics byte-identical
    if (deliveredInApp === 0) camp.status = "failed";
    else if (failed > 0) camp.status = "partially-failed";
    else camp.status = "sent";
  } else { // V99: push/both — "Accepted by FCM" provider acceptance hai, confirmed device delivery nahi
    if (deliveredInApp === 0 && pushSentTotal === 0) camp.status = "failed";
    else if (camp.pushFailed > 0) camp.status = "partially-failed";
    else camp.status = "sent";
  }
  if (notifCampaignsCache.length > 5000) notifCampaignsCache.splice(0, notifCampaignsCache.length - 5000);
  saveNotifCampaigns(notifCampaignsCache);
  return camp;
}
// V96: scheduled campaigns ka processor — har 60s tick (room EXP wala pattern).
// Claim pehle (status "processing" + save), phir deliver — dobara tick aaye to bhi duplicate nahi.
async function processDueNotifications(){
  try {
    const now = Date.now();
    let due = notifCampaignsCache.filter(function(c){
      if (!c) return false;
      if (c.status === "scheduled" && c.scheduledAt) { const t = new Date(c.scheduledAt).getTime(); return Number.isFinite(t) && t <= now; }
      if (c.status === "processing") return true; // crash ke baad reh gaya — resume (idempotent)
      return false;
    });
    for (const c of due) {
      c.status = "processing";
      saveNotifCampaigns(notifCampaignsCache);
      await deliverNotificationCampaign(c);
      try { logModeration("notification_send", "system", c.id, "notification", "", { title: c.title, delivered: c.deliveredCount, failed: c.failedCount, pushEligible: c.pushEligible || 0, pushSent: c.pushSent || 0, pushFailed: c.pushFailed || 0 }); } catch (e) {}
    }
    return due.length;
  } catch (e) { console.error("processDueNotifications failed:", e.message); return 0; }
}
// V96: crash recovery — server start par: "processing" mein phansi campaign jiske 0 inbox
// entries hain, wapas "scheduled" (kabhi bheji hi nahi gayi); kuch entries hain to "processing"
// hi rehne dein — agla tick sirf missing recipients ko bhejega.
function recoverNotifications(){
  try {
    let changed = false;
    notifCampaignsCache.forEach(function(c){
      if (!c || c.status !== "processing") return;
      const sent = notifInboxCache.filter(function(e){ return e && e.campaignId === c.id; }).length;
      const pushSent = (c.pushSentTokens || []).length;
      if (sent === 0 && pushSent === 0) { c.status = "scheduled"; changed = true; } // V99: push bhi 0 ho to hi wapas scheduled — warna resume (missing tokens only)
    });
    if (changed) saveNotifCampaigns(notifCampaignsCache);
  } catch (e) { console.error("recoverNotifications failed:", e.message); }
}
// V96: mass-send guard — ek admin, ek ghante mein zyada se zyada 10 campaigns (in-memory, V89 rate-limit jaisa).
const notifRateMap = {};
function notifRateLimited(email){
  const now = Date.now();
  const arr = (notifRateMap[email] || []).filter(function(t){ return now - t < 3600 * 1000; });
  notifRateMap[email] = arr;
  if (arr.length >= 10) return true;
  arr.push(now);
  notifRateMap[email] = arr;
  return false;
}
function notifCampaignPublic(c){
  return { id: c.id, title: c.title, message: c.message, category: c.category, categoryLabel: NOTIF_CATEGORIES[c.category] || c.category, image: c.image || "", actionLabel: c.actionLabel || "", actionLink: c.actionLink || "", audience: c.audience || { type: "all" }, status: c.status, recipientCount: (typeof c.recipientCount === "number" ? c.recipientCount : null), deliveredCount: c.deliveredCount || 0, failedCount: c.failedCount || 0, skippedBanned: c.skippedBanned || 0, skippedOptOut: c.skippedOptOut || 0, skippedDeactivated: c.skippedDeactivated || 0, readCount: c.readCount || 0, createdBy: c.createdBy || "", createdAt: c.createdAt || "", scheduledAt: c.scheduledAt || "", scheduledTz: c.scheduledTz || "", sentAt: c.sentAt || "", delivery: c.delivery || "inapp", pushEligible: c.pushEligible || 0, pushSent: c.pushSent || 0, pushFailed: c.pushFailed || 0, pushInvalidRemoved: c.pushInvalidRemoved || 0 }; // V99: push counts (default 0 — purani campaigns)
}
function handleAdminNotifPreview(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  if (!featureOn("notifications")) return sendJSON(res, 503, { ok: false, error: "Notifications are turned off by the admin — no new announcements.", featureOff: "notifications" }); // V97
  const audience = (data && data.audience && typeof data.audience === "object") ? data.audience : { type: "all" };
  const r = resolveNotificationAudience(audience, loadUsers());
  sendJSON(res, 200, { ok: true, count: r.recipients.length, skippedBanned: r.skippedBanned, skippedOptOut: r.skippedOptOut, skippedDeactivated: r.skippedDeactivated, totalUsers: r.totalUsers, unresolved: r.unresolved, pushDevices: countPushTokensForUsers(r.recipients), pushEnabled: pushConfigured() }); // V99
}
async function handleAdminNotifCreate(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  if (!featureOn("notifications")) return sendJSON(res, 503, { ok: false, error: "Notifications are turned off by the admin — no new announcements.", featureOff: "notifications" }); // V97
  const err = validateNotifContent(data || {});
  if (err) return sendJSON(res, 400, { ok: false, error: err });
  const delivery = (data && typeof data.delivery === "string") ? data.delivery.trim().toLowerCase() : "inapp";
  if (["inapp", "push", "both"].indexOf(delivery) === -1) return sendJSON(res, 400, { ok: false, error: "Delivery must be in-app, push, or both." });
  if ((delivery === "push" || delivery === "both") && !pushConfigured()) return sendJSON(res, 400, { ok: false, error: "Push is not configured yet — set the Firebase variables on Railway (FIREBASE_SERVICE_ACCOUNT + web config). See the V99 README." }); // V99: push campaign kabhi khamoshi se ghayab na ho
  const mode = data.mode === "schedule" ? "schedule" : "now";
  const audience = (data.audience && typeof data.audience === "object") ? data.audience : { type: "all" };
  const audType = ["all", "active", "inactive", "vip", "non-vip", "level", "specific"].indexOf(audience.type) !== -1 ? audience.type : "all";
  if (audType === "level") {
    const mn = parseInt(audience.levelMin, 10), mx = parseInt(audience.levelMax, 10);
    if (!Number.isFinite(mn) || !Number.isFinite(mx) || mn < 1 || mx > 100 || mn > mx) return sendJSON(res, 400, { ok: false, error: "Level range must be between 1 and 100 (min ≤ max)." });
  }
  if (audType === "specific") {
    const ids = Array.isArray(audience.ids) ? audience.ids.map(function(x){ return String(x || "").trim(); }).filter(function(x){ return !!x; }) : [];
    if (!ids.length) return sendJSON(res, 400, { ok: false, error: "Please enter at least one user ID or name." });
    if (ids.length > 500) return sendJSON(res, 400, { ok: false, error: "Specific audience is limited to 500 users per notification." });
  }
  // V94 idempotency pattern: wahi key + wahi admin dobara aaye to pehli campaign wapas dein, doosri na banayein.
  const idemKey = typeof data.idempotencyKey === "string" ? data.idempotencyKey.trim().slice(0, 80) : "";
  if (idemKey) {
    const existing = notifCampaignsCache.find(function(c){ return c && c.idempotencyKey === idemKey && c.createdBy === session.email; });
    if (existing) return sendJSON(res, 200, { ok: true, campaign: notifCampaignPublic(existing), duplicate: true });
  }
  // V96: schedule-time validation rate-limit SE PEHLE — ghalat request quota na khaye.
  let scheduledAt = "";
  let scheduledTz = "";
  if (mode === "schedule") {
    const t = new Date(data.scheduledAt || "").getTime();
    if (!Number.isFinite(t)) return sendJSON(res, 400, { ok: false, error: "Please choose a valid schedule time." });
    if (t <= Date.now()) return sendJSON(res, 400, { ok: false, error: "Schedule time must be in the future." });
    scheduledAt = new Date(t).toISOString();
    scheduledTz = typeof data.scheduledTz === "string" ? data.scheduledTz.slice(0, 60) : "";
  }
  if (notifRateLimited(session.email)) return sendJSON(res, 429, { ok: false, error: "Too many notifications — max 10 campaigns per hour. Please try again later." });
  const preview = resolveNotificationAudience({ type: audType, ids: audience.ids, levelMin: audience.levelMin, levelMax: audience.levelMax }, loadUsers());
  const camp = {
    id: ntfId(), title: String(data.title).trim(), message: String(data.message).trim(),
    category: data.category, image: (typeof data.image === "string" ? data.image.trim() : ""),
    actionLabel: (typeof data.actionLabel === "string" ? data.actionLabel.trim().slice(0, 30) : ""),
    actionLink: (typeof data.actionLink === "string" ? data.actionLink.trim() : ""),
    audience: { type: audType, ids: (audType === "specific" ? (Array.isArray(audience.ids) ? audience.ids.map(function(x){ return String(x || "").trim(); }).filter(function(x){ return !!x; }) : []) : undefined), levelMin: (audType === "level" ? parseInt(audience.levelMin, 10) : undefined), levelMax: (audType === "level" ? parseInt(audience.levelMax, 10) : undefined) },
    status: (mode === "schedule" ? "scheduled" : "processing"),
    delivery: delivery, pushEligible: 0, pushSent: 0, pushFailed: 0, pushInvalidRemoved: 0, pushSentTokens: [], pushFailedTokens: [], // V99
    recipientCount: (mode === "schedule" ? preview.recipients.length : 0), deliveredCount: 0, failedCount: 0,
    skippedBanned: preview.skippedBanned, skippedOptOut: preview.skippedOptOut, skippedDeactivated: preview.skippedDeactivated,
    readCount: 0, createdBy: session.email, createdAt: new Date().toISOString(),
    scheduledAt: scheduledAt, scheduledTz: scheduledTz, sentAt: "",
    idempotencyKey: idemKey
  };
  notifCampaignsCache.push(camp);
  if (notifCampaignsCache.length > 5000) notifCampaignsCache.splice(0, notifCampaignsCache.length - 5000);
  if (!saveNotifCampaigns(notifCampaignsCache)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  logModeration(mode === "schedule" ? "notification_schedule" : "notification_create", session.email, camp.id, "notification", "", { title: camp.title, category: camp.category, audience: camp.audience, scheduledAt: scheduledAt });
  if (mode === "now") {
    try { await deliverNotificationCampaign(camp); } catch (e) { console.error("V99: deliver failed (campaign kept as processing):", e.message); }
    logModeration("notification_send", session.email, camp.id, "notification", "", { title: camp.title, delivered: camp.deliveredCount, failed: camp.failedCount, pushEligible: camp.pushEligible || 0, pushSent: camp.pushSent || 0, pushFailed: camp.pushFailed || 0 });
  }
  sendJSON(res, 200, { ok: true, campaign: notifCampaignPublic(camp) });
}
function handleAdminNotifList(req, res){
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const id = (params.get("id") || "").trim();
  if (id) {
    const c = notifCampaignsCache.find(function(x){ return x && x.id === id; });
    if (!c) return sendJSON(res, 400, { ok: false, error: "No notification with this ID." });
    const entries = notifInboxCache.filter(function(e){ return e && e.campaignId === id; }).slice().sort(function(a, b){ return (a.createdAt || 0) - (b.createdAt || 0); });
    const readCount = entries.filter(function(e){ return e.status === "read"; }).length;
    sendJSON(res, 200, { ok: true, campaign: notifCampaignPublic(c), readCount: readCount, recipients: entries.map(function(e){ return { user: e.user, status: e.status, createdAt: e.createdAt, readAt: e.readAt }; }) });
    return;
  }
  const status = (params.get("status") || "all").trim();
  const category = (params.get("category") || "all").trim();
  const search = (params.get("q") || "").trim().toLowerCase();
  const limit = Math.max(1, Math.min(100, parseInt(params.get("limit"), 10) || 20));
  const offset = Math.max(0, parseInt(params.get("offset"), 10) || 0);
  let list = notifCampaignsCache.slice().sort(function(a, b){ return (b.createdAt || "") < (a.createdAt || "") ? -1 : 1; });
  if (status !== "all") list = list.filter(function(c){ return c.status === status; });
  if (category !== "all") list = list.filter(function(c){ return c.category === category; });
  if (search) list = list.filter(function(c){ return (c.title || "").toLowerCase().indexOf(search) !== -1 || (c.message || "").toLowerCase().indexOf(search) !== -1 || (c.id || "").toLowerCase().indexOf(search) !== -1; });
  const total = list.length;
  const page = list.slice(offset, offset + limit).map(function(c){
    const p = notifCampaignPublic(c);
    p.readCount = notifInboxCache.filter(function(e){ return e && e.campaignId === c.id && e.status === "read"; }).length;
    return p;
  });
  sendJSON(res, 200, { ok: true, notifications: page, total: total });
}
function handleAdminNotifCancel(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const id = typeof data.id === "string" ? data.id.trim() : "";
  const c = notifCampaignsCache.find(function(x){ return x && x.id === id; });
  if (!c) return sendJSON(res, 400, { ok: false, error: "No notification with this ID." });
  if (c.status !== "scheduled") return sendJSON(res, 400, { ok: false, error: "Only a scheduled notification can be cancelled." });
  c.status = "cancelled";
  saveNotifCampaigns(notifCampaignsCache);
  logModeration("notification_cancel", session.email, c.id, "notification", "", { title: c.title });
  sendJSON(res, 200, { ok: true, campaign: notifCampaignPublic(c) });
}
async function handleAdminNotifRetry(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const id = typeof data.id === "string" ? data.id.trim() : "";
  const c = notifCampaignsCache.find(function(x){ return x && x.id === id; });
  if (!c) return sendJSON(res, 400, { ok: false, error: "No notification with this ID." });
  if (c.status !== "failed" && c.status !== "partially-failed") return sendJSON(res, 400, { ok: false, error: "Only a failed or partially-failed notification can be retried." });
  c.status = "processing";
  saveNotifCampaigns(notifCampaignsCache);
  try { await deliverNotificationCampaign(c); } catch (e) { console.error("V99: retry deliver failed:", e.message); }
  logModeration("notification_retry", session.email, c.id, "notification", "", { title: c.title, delivered: c.deliveredCount, failed: c.failedCount, pushSent: c.pushSent || 0, pushFailed: c.pushFailed || 0 });
  sendJSON(res, 200, { ok: true, campaign: notifCampaignPublic(c) });
}
function handleAdminNotifAnalytics(req, res){
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const from = params.get("from") ? new Date(params.get("from") + "T00:00:00").getTime() : 0;
  const to = params.get("to") ? new Date(params.get("to") + "T23:59:59").getTime() : Date.now();
  const inRange = function(t){ return Number.isFinite(t) && t >= from && t <= to; };
  const camps = notifCampaignsCache.filter(function(c){ return c && inRange(new Date(c.createdAt || 0).getTime()); });
  const inbox = notifInboxCache.filter(function(e){ return e && inRange(e.createdAt || 0); });
  const delivered = inbox.length;
  const read = inbox.filter(function(e){ return e.status === "read"; }).length;
  const failed = camps.reduce(function(s, c){ return s + (c.failedCount || 0); }, 0);
  const targeted = camps.reduce(function(s, c){ return s + (c.recipientCount || 0); }, 0);
  function dayKey(t){ return new Date(t).toISOString().slice(0, 10); }
  const dailyMap = {};
  for (let i = 29; i >= 0; i--) { const d = new Date(Date.now() - i * 86400000); dailyMap[dayKey(d.getTime())] = { date: dayKey(d.getTime()), sent: 0, read: 0 }; }
  inbox.forEach(function(e){ const k = dayKey(e.createdAt || 0); if (dailyMap[k]) { dailyMap[k].sent++; if (e.status === "read") dailyMap[k].read++; } });
  const daily = Object.keys(dailyMap).sort().map(function(k){ return dailyMap[k]; });
  function weekKey(t){ const d = new Date(t); const dow = (d.getDay() + 6) % 7; d.setDate(d.getDate() - dow); return dayKey(d.getTime()); }
  const weeklyMap = {};
  inbox.forEach(function(e){ const k = weekKey(e.createdAt || 0); if (!weeklyMap[k]) weeklyMap[k] = { week: k, sent: 0, read: 0 }; weeklyMap[k].sent++; if (e.status === "read") weeklyMap[k].read++; });
  const weekly = Object.keys(weeklyMap).sort().slice(-12).map(function(k){ return weeklyMap[k]; });
  const monthlyMap = {};
  inbox.forEach(function(e){ const k = new Date(e.createdAt || 0).toISOString().slice(0, 7); if (!monthlyMap[k]) monthlyMap[k] = { month: k, sent: 0, read: 0 }; monthlyMap[k].sent++; if (e.status === "read") monthlyMap[k].read++; });
  const monthly = Object.keys(monthlyMap).sort().slice(-12).map(function(k){ return monthlyMap[k]; });
  const pushEligible = camps.reduce(function(s, c){ return s + (c.pushEligible || 0); }, 0);
  const pushSent = camps.reduce(function(s, c){ return s + (c.pushSent || 0); }, 0);
  const pushFailed = camps.reduce(function(s, c){ return s + (c.pushFailed || 0); }, 0);
  const pushInvalidRemoved = camps.reduce(function(s, c){ return s + (c.pushInvalidRemoved || 0); }, 0);
  sendJSON(res, 200, { ok: true, analytics: {
    totalCampaigns: camps.length, totalTargeted: targeted, delivered: delivered, failed: failed,
    read: read, unread: delivered - read, readRate: delivered > 0 ? Math.round(read / delivered * 1000) / 10 : 0,
    pushEligible: pushEligible, pushSent: pushSent, pushFailed: pushFailed, pushInvalidRemoved: pushInvalidRemoved, pushEnabled: pushConfigured(),
    daily: daily, weekly: weekly, monthly: monthly
  }});
}
// V96: user inbox — app ka ?name= pattern (DMs/gifts jaisa). Koi password/OTP/device token kabhi nahi bhejta.
function handleGetUserNotifications(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const name = cleanName(params.get("name") || "");
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  const limit = Math.max(1, Math.min(100, parseInt(params.get("limit"), 10) || 50));
  const offset = Math.max(0, parseInt(params.get("offset"), 10) || 0);
  const list = notifInboxCache.filter(function(e){ return e && String(e.user).toLowerCase() === key.toLowerCase(); }).slice().sort(function(a, b){ return (b.createdAt || 0) - (a.createdAt || 0); });
  const total = list.length;
  const unread = list.filter(function(e){ return e.status !== "read"; }).length;
  sendJSON(res, 200, { ok: true, notifications: list.slice(offset, offset + limit).map(function(e){ return { id: e.id, campaignId: e.campaignId, title: e.title, message: e.message, category: e.category, image: e.image || "", actionLabel: e.actionLabel || "", actionLink: e.actionLink || "", status: e.status, createdAt: e.createdAt, readAt: e.readAt }; }), total: total, unread: unread });
}
function handleNotifRead(data, res){
  const name = cleanName(data.name);
  const id = typeof data.id === "string" ? data.id.trim() : "";
  if (!name || !id) return sendJSON(res, 400, { ok: false, error: "Invalid request." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  const e = notifInboxCache.find(function(x){ return x && x.id === id && String(x.user).toLowerCase() === key.toLowerCase(); });
  if (!e) return sendJSON(res, 400, { ok: false, error: "No notification with this ID." });
  if (e.status !== "read") { e.status = "read"; e.readAt = Date.now(); saveNotifInbox(notifInboxCache); }
  sendJSON(res, 200, { ok: true });
}
function handleNotifReadAll(data, res){
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  let changed = 0;
  notifInboxCache.forEach(function(e){ if (e && String(e.user).toLowerCase() === key.toLowerCase() && e.status !== "read") { e.status = "read"; e.readAt = Date.now(); changed++; } });
  if (changed) saveNotifInbox(notifInboxCache);
  sendJSON(res, 200, { ok: true, marked: changed });
}
function handleNotifUnreadCount(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const name = cleanName(params.get("name") || "");
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  const unread = notifInboxCache.filter(function(e){ return e && String(e.user).toLowerCase() === key.toLowerCase() && e.status !== "read"; }).length;
  sendJSON(res, 200, { ok: true, unread: unread });
}

// ===== V99: FCM Push Notifications — WEB/PWA ONLY (native APK WebView mein web push nahi chalta) =====
// Server kabhi bhi service-account key ya device token log/return nahi karta. Push band ho to
// in-app system bilkul waisa hi chalta hai jaisa V96 mein tha — koi feature nahi tootta.
const PUSH_TOKENS_FILE = path.join(DATA_DIR, "push-tokens.json");
const PUSH_MAX_PER_USER = 10;
const PUSH_MAX_TOKENS = 5000;
function loadPushTokens(){ try { const s = JSON.parse(fs.readFileSync(PUSH_TOKENS_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function savePushTokens(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(PUSH_TOKENS_FILE, JSON.stringify(list, null, 2)); return true; } catch (e) { console.error("push-tokens.json save nahi hua:", e.message); return false; } }
let pushTokensCache = loadPushTokens();
if (!fs.existsSync(PUSH_TOKENS_FILE)) savePushTokens(pushTokensCache);
let pushAdminState = { enabled: false, error: "not configured" };
function initFirebaseAdmin(){
  if (!firebaseAdmin) { pushAdminState = { enabled: false, error: "firebase-admin not installed" }; console.log("V99: FCM push NOT configured — firebase-admin is not installed (run npm install)."); return; }
  const raw = (process.env.FIREBASE_SERVICE_ACCOUNT || "").trim();
  if (!raw) { pushAdminState = { enabled: false, error: "FIREBASE_SERVICE_ACCOUNT is not set" }; console.log("V99: FCM push NOT configured — FIREBASE_SERVICE_ACCOUNT is not set (in-app notifications still work)."); return; }
  let sa = null;
  try { sa = JSON.parse(raw); } catch (e) { pushAdminState = { enabled: false, error: "FIREBASE_SERVICE_ACCOUNT is not valid JSON" }; console.log("V99: FCM push NOT configured — FIREBASE_SERVICE_ACCOUNT is not valid JSON."); return; }
  if (!sa || typeof sa !== "object" || !sa.private_key || !sa.client_email || !sa.project_id) { pushAdminState = { enabled: false, error: "FIREBASE_SERVICE_ACCOUNT is missing project_id / client_email / private_key" }; console.log("V99: FCM push NOT configured — service account is missing required fields."); return; }
  try {
    if (!firebaseAdmin.apps || firebaseAdmin.apps.length === 0) firebaseAdmin.initializeApp({ credential: firebaseAdmin.credential.cert(sa) });
    pushAdminState = { enabled: true, error: "" };
    console.log("V99: FCM push configured (project: " + sa.project_id + ").");
  } catch (e) { pushAdminState = { enabled: false, error: "Firebase init failed" }; console.log("V99: FCM push NOT configured — Firebase init failed:", e.message); }
}
function pushConfigured(){ return !!(pushAdminState && pushAdminState.enabled && firebaseAdmin); }
function firebaseWebConfig(){
  const apiKey = (process.env.FIREBASE_WEB_API_KEY || "").trim();
  const projectId = (process.env.FIREBASE_WEB_PROJECT_ID || "").trim();
  const messagingSenderId = (process.env.FIREBASE_WEB_MESSAGING_SENDER_ID || "").trim();
  const appId = (process.env.FIREBASE_WEB_APP_ID || "").trim();
  const vapidKey = (process.env.FIREBASE_WEB_VAPID_KEY || "").trim();
  if (!apiKey || !projectId || !messagingSenderId || !appId || !vapidKey) return null;
  return { apiKey: apiKey, authDomain: (process.env.FIREBASE_WEB_AUTH_DOMAIN || "").trim(), projectId: projectId, messagingSenderId: messagingSenderId, appId: appId, vapidKey: vapidKey, pushEnabled: pushConfigured() };
}
initFirebaseAdmin();
function withTimeout(promise, ms){
  return new Promise(function(resolve, reject){
    const t = setTimeout(function(){ reject(new Error("push send timed out")); }, ms);
    if (t.unref) t.unref();
    promise.then(function(v){ clearTimeout(t); resolve(v); }, function(e){ clearTimeout(t); reject(e); });
  });
}
function pushTokensForUsers(recipientKeys){
  const want = {};
  (recipientKeys || []).forEach(function(k){ want[String(k).toLowerCase()] = true; });
  return pushTokensCache.filter(function(t){ return t && t.token && want[String(t.user || "").toLowerCase()]; }).map(function(t){ return { token: t.token, user: t.user }; });
}
function countPushTokensForUsers(recipientKeys){ return pushTokensForUsers(recipientKeys).length; }
function removePushTokens(tokens){
  const drop = {};
  (tokens || []).forEach(function(t){ drop[t] = true; });
  const before = pushTokensCache.length;
  pushTokensCache = pushTokensCache.filter(function(t){ return !(t && drop[t.token]); });
  if (pushTokensCache.length !== before) savePushTokens(pushTokensCache);
  return before - pushTokensCache.length;
}
const PUSH_INVALID_CODES = { "messaging/registration-token-not-registered": 1, "messaging/invalid-registration-token": 1, "messaging/invalid-argument": 1 };
async function sendPushMulticast(tokens, camp){
  const out = { sentTokens: [], failedTokens: [], invalidRemoved: 0 };
  if (!tokens || !tokens.length) return out;
  if (!pushConfigured()) return out;
  let messaging = null;
  try { messaging = firebaseAdmin.messaging(); } catch (e) { out.failedTokens = tokens.slice(); return out; }
  const title = camp.title || "Chai Live";
  const body = camp.message || "";
  const link = typeof camp.actionLink === "string" ? camp.actionLink.trim() : "";
  const msgBase = {
    notification: { title: title, body: body },
    data: { campaignId: String(camp.id || ""), category: String(camp.category || ""), actionLink: link },
    webpush: { notification: { icon: "/icon-192.png", badge: "/icon-192.png", tag: String(camp.id || "chai-live") } }
  };
  if (camp.image && typeof camp.image === "string" && camp.image.indexOf("https://") === 0) msgBase.notification.image = camp.image;
  if (link.indexOf("https://") === 0) msgBase.webpush.fcm_options = { link: link };
  const toRemove = [];
  for (let i = 0; i < tokens.length; i += 500) {
    const chunk = tokens.slice(i, i + 500);
    let resp = null;
    try { resp = await withTimeout(messaging.sendEachForMulticast(Object.assign({ tokens: chunk }, msgBase)), 45000); }
    catch (e) { chunk.forEach(function(t){ out.failedTokens.push(t); }); continue; }
    const responses = (resp && Array.isArray(resp.responses)) ? resp.responses : [];
    chunk.forEach(function(tok, idx){
      const r = responses[idx];
      if (r && r.success) { out.sentTokens.push(tok); return; }
      const code = (r && r.error && r.error.code) || "";
      if (PUSH_INVALID_CODES[code]) { toRemove.push(tok); return; }
      out.failedTokens.push(tok);
    });
  }
  if (toRemove.length) out.invalidRemoved = removePushTokens(toRemove);
  return out;
}
function handlePushRegister(data, res){
  const name = cleanName(data && data.name);
  const token = (data && typeof data.token === "string") ? data.token.trim() : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!token || token.length > 2000) return sendJSON(res, 400, { ok: false, error: "Invalid device token." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 404, { ok: false, error: "No account with this name — please sign up first." });
  const label = (data && typeof data.label === "string") ? data.label.trim().slice(0, 100) : "";
  const now = Date.now();
  const existing = pushTokensCache.find(function(t){ return t && t.token === token; });
  if (existing) { existing.user = key; existing.label = label || existing.label || ""; existing.lastSeenAt = now; }
  else {
    pushTokensCache.push({ token: token, user: key, platform: "web", label: label, createdAt: now, lastSeenAt: now });
    if (pushTokensCache.length > PUSH_MAX_TOKENS) pushTokensCache.splice(0, pushTokensCache.length - PUSH_MAX_TOKENS);
    const mine = pushTokensCache.filter(function(t){ return t && String(t.user).toLowerCase() === key.toLowerCase(); }).sort(function(a, b){ return (a.createdAt || 0) - (b.createdAt || 0); });
    if (mine.length > PUSH_MAX_PER_USER) { const drop = {}; mine.slice(0, mine.length - PUSH_MAX_PER_USER).forEach(function(t){ drop[t.token] = true; }); pushTokensCache = pushTokensCache.filter(function(t){ return !(t && drop[t.token]); }); }
  }
  savePushTokens(pushTokensCache);
  const devices = pushTokensCache.filter(function(t){ return t && String(t.user).toLowerCase() === key.toLowerCase(); }).length;
  sendJSON(res, 200, { ok: true, registered: true, pushEnabled: pushConfigured(), devices: devices });
}
function handlePushUnregister(data, res){
  const name = cleanName(data && data.name);
  const token = (data && typeof data.token === "string") ? data.token.trim() : "";
  if (!name || !token) return sendJSON(res, 400, { ok: false, error: "Invalid request." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 404, { ok: false, error: "No account with this name." });
  const before = pushTokensCache.length;
  pushTokensCache = pushTokensCache.filter(function(t){ return !(t && t.token === token && String(t.user).toLowerCase() === key.toLowerCase()); });
  if (pushTokensCache.length !== before) savePushTokens(pushTokensCache);
  sendJSON(res, 200, { ok: true, removed: pushTokensCache.length !== before });
}
function handlePushStatus(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const name = cleanName(params.get("name") || "");
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 404, { ok: false, error: "No account with this name." });
  const devices = pushTokensCache.filter(function(t){ return t && String(t.user).toLowerCase() === key.toLowerCase(); }).length;
  sendJSON(res, 200, { ok: true, pushEnabled: pushConfigured(), registeredDevices: devices });
}
function handleAdminPushStats(req, res){
  if (!requireAdminToken(req, null, res)) return;
  const byUser = {};
  pushTokensCache.forEach(function(t){ if (!t || !t.token) return; const u = String(t.user || "").toLowerCase(); byUser[u] = (byUser[u] || 0) + 1; });
  const tokensByUser = Object.keys(byUser).map(function(u){ return { user: u, count: byUser[u] }; }).sort(function(a, b){ return b.count - a.count; });
  sendJSON(res, 200, { ok: true, pushEnabled: pushConfigured(), totalTokens: pushTokensCache.length, usersWithTokens: tokensByUser.length, tokensByUser: tokensByUser });
}

// V93: Temp ban expiry sweep — waqt khatam ho to ban khud-ba-khud khatam.
// Backend enforcement hai (display nahi): login/heartbeat/admin list se pehle chalta hai.
function sweepExpiredBans(users){
  let changed = false;
  const now = Date.now();
  Object.keys(users || {}).forEach(function(k){
    const u = users[k];
    if (!u || !u.banned || !u.banExpiresAt) return;
    const exp = new Date(u.banExpiresAt).getTime();
    if (Number.isFinite(exp) && now > exp) {
      u.banned = false; u.banReason = ""; u.bannedBy = ""; u.bannedAt = ""; u.banExpiresAt = null;
      changed = true;
      logModeration("ban_expired", "system", k, "user", "Temporary ban expired", {});
    }
  });
  return changed;
}

// In-memory block cache — socket hot path ke liye (file har dafa nahi parhte).
// REST aur socket handlers is cache ko update karte hain aur file save karte hain.
let blocksCache = loadBlocks();

function cleanName(s) {
  return typeof s === "string" ? s.trim() : "";
}

// Naam ka muqabla hamesha case-insensitive (register/login jaisa).
function blocksListOf(name) {
  const key = Object.keys(blocksCache).find((k) => k.toLowerCase() === name.toLowerCase());
  return key ? blocksCache[key] : [];
}

function hasBlocked(blocker, target) {
  if (!blocker || !target) return false;
  return blocksListOf(blocker).some((n) => n.toLowerCase() === target.toLowerCase());
}

// Duplicate block no-op success hai. Save fail ho to cache wapas.
function addBlock(blocker, target) {
  const key = Object.keys(blocksCache).find((k) => k.toLowerCase() === blocker.toLowerCase());
  const list = key ? blocksCache[key] : [];
  if (list.some((n) => n.toLowerCase() === target.toLowerCase())) return true;
  const newList = list.concat([target]);
  if (key) blocksCache[key] = newList; else blocksCache[blocker] = newList;
  if (!saveBlocks(blocksCache)) {
    if (key) blocksCache[key] = list; else delete blocksCache[blocker];
    return false;
  }
  return true;
}

function removeBlock(blocker, target) {
  const key = Object.keys(blocksCache).find((k) => k.toLowerCase() === blocker.toLowerCase());
  if (!key) return true;
  const old = blocksCache[key];
  const list = old.filter((n) => n.toLowerCase() !== target.toLowerCase());
  if (!list.length) delete blocksCache[key]; else blocksCache[key] = list;
  if (!saveBlocks(blocksCache)) {
    blocksCache[key] = old;
    return false;
  }
  return true;
}

// V76-new: Password hashing — scrypt (salted, slow hash). Purane SHA-256 hash bhi verify hote hain
// (legacy accounts), aur pehli kamyab login par scrypt mein upgrade ho jate hain — account/data nahi badalta.
function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString("hex");
  const derived = crypto.scryptSync(password, salt, 64).toString("hex");
  return "scrypt:" + salt + ":" + derived;
}
function isLegacyHash(stored) {
  return typeof stored === "string" && /^[0-9a-f]{64}$/.test(stored);
}
function verifyPassword(password, stored) {
  if (typeof stored !== "string" || !password) return false;
  if (stored.indexOf("scrypt:") === 0) {
    const parts = stored.split(":");
    if (parts.length !== 3) return false;
    try {
      const derived = crypto.scryptSync(password, parts[1], 64).toString("hex");
      return crypto.timingSafeEqual(Buffer.from(derived, "hex"), Buffer.from(parts[2], "hex"));
    } catch (e) { return false; }
  }
  if (isLegacyHash(stored)) {
    return crypto.createHash("sha256").update(password).digest("hex") === stored;
  }
  return false;
}

// LAN IP nikaalein (phone se connect karne ke liye)
function getLanIPs() {
  const ips = [];
  const ifaces = os.networkInterfaces();
  Object.keys(ifaces).forEach((name) => {
    ifaces[name].forEach((info) => {
      if (info.family === "IPv4" && !info.internal) ips.push(info.address);
    });
  });
  return ips;
}

// Self-signed certificate: pehli dafa banayein, phir reuse karein
function ensureCert() {
  try {
    if (fs.existsSync(CERT_FILE) && fs.existsSync(KEY_FILE)) {
      return { key: fs.readFileSync(KEY_FILE), cert: fs.readFileSync(CERT_FILE) };
    }
  } catch (e) {}
  const altNames = [
    { type: 2, value: "localhost" },
    { type: 7, ip: "127.0.0.1" }
  ];
  getLanIPs().forEach((ip) => altNames.push({ type: 7, ip: ip }));
  const pems = selfsigned.generate(
    [{ name: "commonName", value: "localhost" }],
    {
      keySize: 2048,
      days: 365,
      algorithm: "sha256",
      extensions: [{ name: "subjectAltName", altNames: altNames }]
    }
  );
  fs.writeFileSync(KEY_FILE, pems.private);
  fs.writeFileSync(CERT_FILE, pems.cert);
  return { key: pems.private, cert: pems.cert };
}

function sendJSON(res, status, obj) {
  res.writeHead(status, { "Content-Type": "application/json" });
  res.end(JSON.stringify(obj));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let data = "";
    let totalReceived = 0;
    let overSoft = false;
    let settled = false;
    function done(err, val) { if (settled) return; settled = true; if (err) reject(err); else resolve(val); }
    req.on("data", (chunk) => {
      totalReceived += chunk.length;
      if (totalReceived > 5000000) { // V100: hard cap 5MB — connection band karein
        try { req.destroy(); } catch (e) {}
        done(new Error("Body too big"));
        return;
      }
      if (totalReceived > 1000000) { overSoft = true; return; } // V100: soft cap 1MB — chunk khate rahein, save na karein (connection zinda rehta hai)
      data += chunk;
    });
    req.on("end", () => {
      if (overSoft) return done(new Error("Body too big"));
      try {
        done(null, JSON.parse(data || "{}"));
      } catch (e) {
        done(new Error("Invalid JSON"));
      }
    });
    req.on("error", (e) => done(e));
  });
}

// V100: data URL ka prefix kaafi nahi — asal bytes check karein (PNG/JPEG magic bytes).
// EXE ya HTML bytes ko .png naam se save hone se rokein.
function isRealImage(buf, kind) {
  if (!buf || !Buffer.isBuffer(buf) || buf.length < 8) return false;
  if (kind === "png") return buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4E && buf[3] === 0x47 && buf[4] === 0x0D && buf[5] === 0x0A && buf[6] === 0x1A && buf[7] === 0x0A;
  if (kind === "jpeg") return buf[0] === 0xFF && buf[1] === 0xD8 && buf[2] === 0xFF;
  return false;
}

// v24: Profile photo upload — client 256px JPEG bhejta hai, file /data/avatars mein.
function handleAvatar(data, res) {
  if (!featureOn("profile")) return sendJSON(res, 503, { ok: false, error: "Profile editing is turned off by the admin.", featureOff: "profile" }); // V97
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const image = typeof data.image === "string" ? data.image : "";
  const m = image.match(/^data:image\/(jpeg|png);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return sendJSON(res, 400, { ok: false, error: "Please choose a photo." });
  const buf = Buffer.from(m[2], "base64");
  if (buf.length > 200 * 1024) return sendJSON(res, 400, { ok: false, error: "Photo is too big." });
  if (!isRealImage(buf, m[1])) return sendJSON(res, 400, { ok: false, error: "Please choose a real photo (JPEG or PNG)." }); // V100: sirf prefix nahi, bytes bhi check
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  const safe = key.toLowerCase().replace(/[^a-z0-9]/g, "") || "user";
  const ext = m[1] === "png" ? "png" : "jpg";
  try {
    fs.mkdirSync(AVATAR_DIR, { recursive: true });
    fs.writeFileSync(path.join(AVATAR_DIR, safe + "." + ext), buf);
    const other = ext === "jpg" ? "png" : "jpg";
    try { fs.unlinkSync(path.join(AVATAR_DIR, safe + "." + other)); } catch (e) {}
  } catch (e) { return sendJSON(res, 500, { ok: false, error: "Could not save the photo." }); }
  users[key].avatar = "/avatars/" + safe + "." + ext;
  saveUsers(users);
  sendJSON(res, 200, { ok: true, avatar: users[key].avatar });
}
function handleGetAvatar(req, res) {
  const file = req.url.slice("/avatars/".length).split("?")[0];
  if (!/^[a-z0-9_-]+\.(jpg|png)$/.test(file)) { res.writeHead(404); res.end("Not found"); return; }
  const full = path.join(AVATAR_DIR, file);
  fs.readFile(full, (err, data) => {
    if (err) { res.writeHead(404); res.end("Not found"); return; }
    res.writeHead(200, { "Content-Type": file.endsWith(".png") ? "image/png" : "image/jpeg", "Cache-Control": "public, max-age=86400" });
    res.end(data);
  });
}

// v73: Profile cover photo serve karna (avatars jaisa).
function handleGetCover(req, res) {
  const file = req.url.slice("/covers/".length).split("?")[0];
  if (!/^[a-z0-9_-]+\.(jpg|png)$/.test(file)) { res.writeHead(404); res.end("Not found"); return; }
  const full = path.join(COVER_DIR, file);
  fs.readFile(full, (err, data) => {
    if (err) { res.writeHead(404); res.end("Not found"); return; }
    res.writeHead(200, { "Content-Type": file.endsWith(".png") ? "image/png" : "image/jpeg", "Cache-Control": "public, max-age=86400" });
    res.end(data);
  });
}

// V109: PK history — server-side record, viewable (public stats).
function handleGetPkHistory(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  let limit = parseInt(params.get("limit") || "20", 10); if (isNaN(limit) || limit < 1) limit = 20; if (limit > 50) limit = 50;
  const room = typeof params.get("room") === "string" ? params.get("room") : "";
  let list = pkHistoryCache.slice().reverse();
  if (room) list = list.filter(function(h){ return h.roomA === room || h.roomB === room; });
  sendJSON(res, 200, { ok: true, history: list.slice(0, limit), total: pkHistoryCache.length });
}
// V109: host-uploaded audio file serve karna (sirf is server ke music dir se).
function handleGetMusicFile(req, res){
  const file = req.url.slice("/music-file/".length).split("?")[0];
  if (!/^[a-z0-9_-]+\.(mp3|m4a|wav|ogg|flac)$/.test(file)) { res.writeHead(404); res.end("Not found"); return; }
  const full = path.join(MUSIC_DIR, file);
  fs.readFile(full, (err, data) => {
    if (err) { res.writeHead(404); res.end("Not found"); return; }
    const ext = file.split(".").pop();
    const ct = ext === "mp3" ? "audio/mpeg" : ext === "m4a" ? "audio/mp4" : ext === "wav" ? "audio/wav" : ext === "ogg" ? "audio/ogg" : "audio/flac";
    res.writeHead(200, { "Content-Type": ct, "Cache-Control": "public, max-age=86400" });
    res.end(data);
  });
}
// V109: host-only audio upload — raw bytes, magic-byte validation (V100 image rule jaisi).
function handleMusicUpload(req, res){
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const room = params.get("room") || "";
  const host = cleanName(params.get("host") || "");
  const name = (params.get("name") || "My Song").slice(0, 60);
  if (!room || !room.startsWith("live-") || !liveRooms[room]) return sendJSON(res, 400, { ok: false, error: "No live room." });
  if (!host || liveRooms[room].host.toLowerCase() !== host.toLowerCase()) return sendJSON(res, 403, { ok: false, error: "Only the host can upload music." });
  const chunks = []; let total = 0; let tooBig = false;
  req.on("data", (c) => { total += c.length; if (total > MUSIC_MAX_BYTES) { tooBig = true; return; } chunks.push(c); });
  req.on("end", () => {
    if (tooBig) return sendJSON(res, 413, { ok: false, error: "Audio is too big (max 12MB)." });
    const buf = Buffer.concat(chunks);
    const kind = isRealAudio(buf);
    if (!kind) return sendJSON(res, 400, { ok: false, error: "Please choose a real audio file (MP3, M4A, WAV, OGG or FLAC)." });
    try { fs.mkdirSync(MUSIC_DIR, { recursive: true }); } catch (e) {}
    const id = "up-" + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
    const file = id + "." + kind;
    try { fs.writeFileSync(path.join(MUSIC_DIR, file), buf); } catch (e) { return sendJSON(res, 500, { ok: false, error: "Could not save the audio." }); }
    const track = { id: id, name: name, artist: host, category: "Uploads", url: "/music-file/" + file, source: "upload" };
    if (!roomMusicUploads[room]) roomMusicUploads[room] = [];
    roomMusicUploads[room].push(track);
    sendJSON(res, 200, { ok: true, track: track });
  });
  req.on("error", () => { try { sendJSON(res, 400, { ok: false, error: "Upload failed." }); } catch (e) {} });
}

// v73: Bio update karna (max 150 chars).
function handleBio(data, res) {
  if (!featureOn("profile")) return sendJSON(res, 503, { ok: false, error: "Profile editing is turned off by the admin.", featureOff: "profile" }); // V97
  const name = cleanName(data.name);
  const bio = typeof data.bio === "string" ? data.bio.slice(0, 150) : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  users[key].bio = bio;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Bio could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, bio: bio });
}

// v76: Edit Profile — display name + bio + ONE-TIME User ID change. Sab kuch backend se enforce hota hai.
function handleProfileUpdate(data, res) {
  if (!featureOn("profile")) return sendJSON(res, 503, { ok: false, error: "Profile editing is turned off by the admin.", featureOff: "profile" }); // V97
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  const u = users[key];
  // Display name — required, khali nahi ho sakta (login name se alag field).
  const displayName = typeof data.displayName === "string" ? data.displayName.trim().slice(0, 30) : "";
  if (!displayName) return sendJSON(res, 400, { ok: false, error: "Display name cannot be empty." });
  const bio = typeof data.bio === "string" ? data.bio.trim().slice(0, 150) : (u.bio || "");
  // One-time User ID change — sirf ek dafa, backend se lock.
  let newId = typeof data.newId === "string" ? data.newId.trim() : "";
  let idChangedNow = false;
  if (newId) {
    if (u.idChanged) return sendJSON(res, 400, { ok: false, error: "You have already changed your User ID once." });
    if (String(u.id).toLowerCase() === newId.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "This is already your User ID — please enter a different one." });
    if (!/^[A-Za-z0-9]{3,20}$/.test(newId)) return sendJSON(res, 400, { ok: false, error: "User ID must be 3–20 English letters and/or numbers only." });
    const taken = Object.keys(users).some(function(k){ return k.toLowerCase() !== key.toLowerCase() && users[k] && String(users[k].id || "").toLowerCase() === newId.toLowerCase(); });
    if (taken) return sendJSON(res, 400, { ok: false, error: "This User ID is already taken — please choose another one." });
    u.id = newId;
    u.idChanged = true;
    idChangedNow = true;
  }
  u.displayName = displayName;
  u.bio = bio;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save your profile — please try again." });
  sendJSON(res, 200, { ok: true, displayName: u.displayName, bio: u.bio, id: u.id, idChanged: !!u.idChanged, idChangedNow: idChangedNow });
}

// v73: Cover photo upload (avatar jaisa — 1200x400 tak resize client karta hai).
function handleCover(data, res) {
  if (!featureOn("profile")) return sendJSON(res, 503, { ok: false, error: "Profile editing is turned off by the admin.", featureOff: "profile" }); // V97
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const image = typeof data.image === "string" ? data.image : "";
  const m = image.match(/^data:image\/(jpeg|png);base64,([A-Za-z0-9+/=]+)$/);
  if (!m) return sendJSON(res, 400, { ok: false, error: "Please choose a cover photo." });
  const buf = Buffer.from(m[2], "base64");
  if (buf.length > 400 * 1024) return sendJSON(res, 400, { ok: false, error: "Cover photo is too big." });
  if (!isRealImage(buf, m[1])) return sendJSON(res, 400, { ok: false, error: "Please choose a real photo (JPEG or PNG)." }); // V100: sirf prefix nahi, bytes bhi check
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  const safe = key.toLowerCase().replace(/[^a-z0-9]/g, "") || "user";
  const ext = m[1] === "png" ? "png" : "jpg";
  try {
    fs.mkdirSync(COVER_DIR, { recursive: true });
    fs.writeFileSync(path.join(COVER_DIR, safe + "." + ext), buf);
    const other = ext === "jpg" ? "png" : "jpg";
    try { fs.unlinkSync(path.join(COVER_DIR, safe + "." + other)); } catch (e) {}
  } catch (e) { return sendJSON(res, 500, { ok: false, error: "Could not save the cover photo." }); }
  users[key].cover = "/covers/" + safe + "." + ext;
  saveUsers(users);
  sendJSON(res, 200, { ok: true, cover: users[key].cover });
}

// v73: Profile par dikhane wala badge choose karna (sirf kamaya hua badge).
function handleBadge(data, res) {
  const name = cleanName(data.name);
  const badge = typeof data.badge === "string" ? data.badge.trim() : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  const earned = ["", "level"];
  if ((users[key].livesHosted || 0) > 0) earned.push("host");
  if ((users[key].followers || []).length >= 100) earned.push("fan100");
  if (!earned.includes(badge)) return sendJSON(res, 400, { ok: false, error: "This badge is not earned yet." });
  users[key].activeBadge = badge;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Badge could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, activeBadge: badge });
}

// v73: Live Schedule — naya scheduled live banana.
function handleSchedule(data, res) {
  const name = cleanName(data.name);
  const title = typeof data.title === "string" ? data.title.trim().slice(0, 80) : "";
  const date = typeof data.date === "string" ? data.date.trim() : "";
  const time = typeof data.time === "string" ? data.time.trim() : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!title) return sendJSON(res, 400, { ok: false, error: "Please enter a live title." });
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}$/.test(time)) return sendJSON(res, 400, { ok: false, error: "Please choose a valid date and time." });
  const when = new Date(date + "T" + time + ":00").getTime();
  if (isNaN(when) || when < Date.now() - 60000) return sendJSON(res, 400, { ok: false, error: "Please choose a future date and time." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  const list = loadSchedules();
  const item = { id: "sch_" + Date.now().toString(36) + Math.floor(Math.random() * 1000), host: key, title: title, date: date, time: time, when: when, createdAt: Date.now() };
  list.push(item);
  if (!saveSchedules(list)) return sendJSON(res, 500, { ok: false, error: "Schedule could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, schedule: item });
}

// v73: Live Schedule — scheduled live delete karna.
function handleScheduleDelete(data, res) {
  const name = cleanName(data.name);
  const id = typeof data.id === "string" ? data.id : "";
  if (!name || !id) return sendJSON(res, 400, { ok: false, error: "Missing information." });
  const list = loadSchedules();
  const idx = list.findIndex(function(s){ return s && s.id === id && s.host && s.host.toLowerCase() === name.toLowerCase(); });
  if (idx < 0) return sendJSON(res, 400, { ok: false, error: "Schedule not found." });
  list.splice(idx, 1);
  if (!saveSchedules(list)) return sendJSON(res, 500, { ok: false, error: "Could not delete — please try again." });
  sendJSON(res, 200, { ok: true });
}

// v73: Live Schedule list (upcoming + past).
function handleGetSchedules(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const list = loadSchedules().filter(function(s){ return s && s.host && s.host.toLowerCase() === name.toLowerCase(); }).sort(function(a, b){ return (a.when || 0) - (b.when || 0); });
  sendJSON(res, 200, { ok: true, schedules: list });
}

// v73: My Past Lives — server par save ki hui live history.
function handleGetLives(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const list = loadLives().filter(function(l){ return l && l.host && l.host.toLowerCase() === name.toLowerCase(); }).sort(function(a, b){ return (b.date || 0) - (a.date || 0); }).slice(0, 100);
  sendJSON(res, 200, { ok: true, lives: list });
}

// v73: My Gifts — mile hue gifts (sender, gift, value, time).
function handleGetGiftsReceived(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const list = giftLogCache.filter(function(g){ return g && g.to && g.to.toLowerCase() === name.toLowerCase(); }).sort(function(a, b){ return (b.time || 0) - (a.time || 0); }).slice(0, 200);
  const totalValue = list.reduce(function(s, g){ return s + (g.cost || 0); }, 0);
  sendJSON(res, 200, { ok: true, gifts: list, count: list.length, totalValue: totalValue });
}

// v73: DMs — conversation list (aakhri message + unread count).
function handleGetDMs(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const dms = loadDMs();
  const me = name.toLowerCase();
  const convs = [];
  Object.keys(dms).forEach(function(key){
    const parts = key.split("|");
    if (parts.length !== 2) return;
    if (parts[0] !== me && parts[1] !== me) return;
    const other = parts[0] === me ? parts[1] : parts[0];
    const msgs = dms[key] || [];
    if (!msgs.length) return;
    const last = msgs[msgs.length - 1];
    const unread = msgs.filter(function(m){ return m && m.to && String(m.to).toLowerCase() === me && !m.read; }).length;
    convs.push({ with: other, lastText: last.text || "", lastTime: last.time || 0, unread: unread });
  });
  convs.sort(function(a, b){ return (b.lastTime || 0) - (a.lastTime || 0); });
  sendJSON(res, 200, { ok: true, conversations: convs });
}

// v73: DM thread (do users ke beech ke messages).
function handleGetDM(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const user = (q.user || "").trim().toLowerCase();
  const withUser = (q.with || "").trim().toLowerCase();
  if (!user || !withUser) return sendJSON(res, 400, { ok: false, error: "Missing information." });
  const dms = loadDMs();
  const key = [user, withUser].sort().join("|");
  const msgs = (dms[key] || []).slice(-200);
  sendJSON(res, 200, { ok: true, messages: msgs });
}

// v73: DM bhejna (sirf real accounts ko; blocked users ko nahi).
function handleDM(data, res) {
  if (!featureOn("privateChat")) return sendJSON(res, 503, { ok: false, error: "Private messages are turned off by the admin.", featureOff: "privateChat" }); // V97
  const from = cleanName(data.from);
  const to = cleanName(data.to);
  const text = typeof data.text === "string" ? data.text.trim().slice(0, 500) : "";
  if (!from || !to) return sendJSON(res, 400, { ok: false, error: "Missing information." });
  if (!text) return sendJSON(res, 400, { ok: false, error: "Please type a message." });
  if (from.toLowerCase() === to.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "You cannot message yourself." });
  const users = loadUsers();
  const fromKey = findUserKey(users, from);
  const toKey = findUserKey(users, to);
  if (!fromKey) return sendJSON(res, 400, { ok: false, error: "Please sign up first." });
  if (!toKey) return sendJSON(res, 400, { ok: false, error: "User not found — only real accounts can be messaged." });
  normalizeUser(users[fromKey], users);
  normalizeUser(users[toKey], users);
  const blocks = loadBlocks();
  const blocked = (blocks[toKey] || []).some(function(b){ return b && b.toLowerCase() === fromKey.toLowerCase(); });
  if (blocked) return sendJSON(res, 400, { ok: false, error: "This user has blocked you." });
  if (users[toKey].dndStrangers && !(users[toKey].followers || []).some(function(n){ return n.toLowerCase() === fromKey.toLowerCase(); })) {
    return sendJSON(res, 400, { ok: false, error: "This user only accepts messages from followers." });
  }
  const dms = loadDMs();
  const key = [fromKey.toLowerCase(), toKey.toLowerCase()].sort().join("|");
  if (!dms[key]) dms[key] = [];
  const msg = { from: fromKey, to: toKey, text: text, time: Date.now(), read: false };
  dms[key].push(msg);
  if (dms[key].length > 500) dms[key].splice(0, dms[key].length - 500);
  if (!saveDMs(dms)) return sendJSON(res, 500, { ok: false, error: "Message could not be sent — please try again." });
  // v73: agar recipient online hai to usko foran "dm" event bhejo (badge + thread update).
  try {
    io.sockets.sockets.forEach(function(s){
      if (s && s.data && s.data.userName && s.data.userName.toLowerCase() === toKey.toLowerCase()) {
        s.emit("dm", { from: fromKey, text: text, time: msg.time });
      }
    });
  } catch (e) {}
  sendJSON(res, 200, { ok: true, message: msg });
}

// v73: DM conversation ko read mark karna.
function handleDMRead(data, res) {
  const user = cleanName(data.user).toLowerCase();
  const withUser = cleanName(data.with).toLowerCase();
  if (!user || !withUser) return sendJSON(res, 400, { ok: false, error: "Missing information." });
  const dms = loadDMs();
  const key = [user, withUser].sort().join("|");
  const msgs = dms[key] || [];
  let changed = false;
  msgs.forEach(function(m){ if (m && m.to && String(m.to).toLowerCase() === user && !m.read) { m.read = true; changed = true; } });
  if (changed) saveDMs(dms);
  sendJSON(res, 200, { ok: true });
}

// v73: Wallet activity / transaction history.
function handleGetTx(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim().toLowerCase();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const list = txCache.filter(function(t){ return t && t.user && t.user.toLowerCase() === name; }).sort(function(a, b){ return (b.time || 0) - (a.time || 0); }).slice(0, 200);
  sendJSON(res, 200, { ok: true, transactions: list });
}

// v73: Account deactivation (password se confirm; login band ho jata hai).
function handleDeactivate(data, res) {
  const name = cleanName(data.name);
  const password = typeof data.password === "string" ? data.password : "";
  if (!name || !password) return sendJSON(res, 400, { ok: false, error: "Please enter your password to confirm." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  if (!verifyPassword(password, users[key].pass)) return sendJSON(res, 400, { ok: false, error: "Wrong password." }); // V100: hashPassword har dafa naya salt banata hai — kabhi match nahi hota; verifyPassword use karein
  normalizeUser(users[key], users);
  users[key].deactivated = true;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not deactivate — please try again." });
  sendJSON(res, 200, { ok: true });
}

// v73: Support ticket banana (Help & Support — FAQ / Complaint / Report / Account / Payment).
function handleTicket(data, res) {
  const name = cleanName(data.name);
  const category = typeof data.category === "string" ? data.category.trim().slice(0, 40) : "General";
  const subject = typeof data.subject === "string" ? data.subject.trim().slice(0, 120) : "";
  const message = typeof data.message === "string" ? data.message.trim().slice(0, 1000) : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!subject || !message) return sendJSON(res, 400, { ok: false, error: "Please enter a subject and describe the problem." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  const list = loadTickets();
  const ticket = { id: "tkt_" + Date.now().toString(36) + Math.floor(Math.random() * 1000), user: key, category: category, subject: subject, message: message, status: "open", createdAt: Date.now() };
  list.push(ticket);
  if (!saveTickets(list)) return sendJSON(res, 500, { ok: false, error: "Ticket could not be submitted — please try again." });
  sendJSON(res, 200, { ok: true, ticket: ticket });
}

// v73: Apne support tickets ki list + status.
function handleGetTickets(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim().toLowerCase();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const list = loadTickets().filter(function(t){ return t && t.user && t.user.toLowerCase() === name; }).sort(function(a, b){ return (b.createdAt || 0) - (a.createdAt || 0); }).slice(0, 100);
  sendJSON(res, 200, { ok: true, tickets: list });
}

// v74: Daily Tasks — har task ki progress asli data se (lives, gifts, likes, fans, daily claim).
function computeDailyTasks(users, key, u) {
  const today = todayStr();
  const dayStart = new Date(today + "T00:00:00Z").getTime();
  // v73 lives use { host, date } — NOT { user, time }.
  const livesToday = loadLives().filter(function(l){ return l && l.host && l.host.toLowerCase() === key.toLowerCase() && (l.date || 0) >= dayStart; }).length;
  const giftsToday = giftLogCache.filter(function(g){ return g && g.from && g.from.toLowerCase() === key.toLowerCase() && (g.time || 0) >= dayStart; }).length;
  const claims = loadDaily();
  const defs = [
    // daily_coins: "done" matlab reward AVAILABLE hai (abhi claim nahi hua) — claim karna hi task poora karna hai.
    { id: "daily_coins", name: "Daily Free Coins", desc: "Claim your 500 free coins for today", cur: (u.lastClaim === today ? 1 : 0), need: 1, reward: DAILY_COINS, daily: true, done: (u.lastClaim !== today) },
    { id: "first_live", name: "Go Live Today", desc: "Host a live stream today", cur: livesToday, need: 1, reward: 100, daily: true },
    { id: "send_gifts", name: "Send 3 Gifts", desc: "Send 3 gifts to any host today", cur: giftsToday, need: 3, reward: 50, daily: true },
    { id: "get_likes", name: "Get 10 Likes", desc: "Receive 10 likes on your lives in total", cur: u.likesReceived || 0, need: 10, reward: 100, daily: false },
    { id: "get_fans", name: "Get 10 Fans", desc: "Reach 10 followers in total", cur: (u.followers || []).length, need: 10, reward: 50, daily: false },
    { id: "host_10", name: "Host 10 Lives", desc: "Host 10 live streams in total", cur: u.livesHosted || 0, need: 10, reward: 200, daily: false }
  ];
  return defs.map(function(t){
    const claimKey = key + "|" + t.id + "|" + (t.daily ? today : "once");
    const done = (typeof t.done === "boolean") ? t.done : (t.cur >= t.need);
    return { id: t.id, name: t.name, desc: t.desc, cur: Math.min(t.cur, t.need), need: t.need, reward: t.reward, daily: t.daily, done: done, claimed: !!claims[claimKey] || (t.id === "daily_coins" && u.lastClaim === today) };
  });
}
function handleGetDaily(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim().toLowerCase();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  normalizeUser(users[key], users);
  sendJSON(res, 200, { ok: true, tasks: computeDailyTasks(users, key, users[key]), coins: users[key].coins });
}
function handleDailyClaim(data, res) {
  const name = cleanName(data.name);
  const taskId = typeof data.taskId === "string" ? data.taskId.trim() : "";
  if (!name || !taskId) return sendJSON(res, 400, { ok: false, error: "Name and task are required." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  normalizeUser(users[key], users);
  const u = users[key];
  const tasks = computeDailyTasks(users, key, u);
  const task = tasks.find(function(t){ return t.id === taskId; });
  if (!task) return sendJSON(res, 400, { ok: false, error: "Unknown task." });
  if (!task.done) return sendJSON(res, 400, { ok: false, error: "This task is not complete yet." });
  if (task.claimed) return sendJSON(res, 400, { ok: false, error: "Reward already claimed." });
  // daily_coins: yehi claim daily free coins bhi hai (lastClaim set karein).
  if (taskId === "daily_coins") {
    if (u.lastClaim === todayStr()) return sendJSON(res, 400, { ok: false, error: "You already claimed today's free coins." });
    u.lastClaim = todayStr();
  }
  const prevReward = u.coins;
  u.coins += task.reward;
  const claims = loadDaily();
  claims[key + "|" + taskId + "|" + (task.daily ? todayStr() : "once")] = Date.now();
  if (!saveDaily(claims) || !saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Claim could not be saved — please try again." });
  logTx(key, "daily_reward", task.reward, "Daily Task: " + task.name, { prevBalance: prevReward, newBalance: u.coins });
  sendJSON(res, 200, { ok: true, coins: u.coins, reward: task.reward, task: task.name });
}

// v73: Settings preferences (language, notifications, sound) save karna.
function handleSettings(data, res) {
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  if (typeof data.lang === "string" && (data.lang === "en" || data.lang === "ur")) users[key].lang = data.lang;
  if (typeof data.notifFollows === "boolean") users[key].notifFollows = data.notifFollows;
  if (typeof data.notifGifts === "boolean") users[key].notifGifts = data.notifGifts;
  if (typeof data.notifLikes === "boolean") users[key].notifLikes = data.notifLikes;
  if (typeof data.notifMessages === "boolean") users[key].notifMessages = data.notifMessages;
  if (typeof data.notifAnnouncements === "boolean") users[key].notifAnnouncements = data.notifAnnouncements; // V96: admin announcements on/off
  if (typeof data.soundOn === "boolean") users[key].soundOn = data.soundOn;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Settings could not be saved — please try again." });
  sendJSON(res, 200, { ok: true });
}

// v73: Ranking leaderboard — Top Hosts (XP), Top Gifters (gift value, period), Top Fans (followers).
function handleGetLeaderboard(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const period = (q.period || "all").trim().toLowerCase();
  const now = new Date();
  let since = 0;
  if (period === "daily") { since = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime(); } // V109: Daily rankings (aaj ke gifts)
  else if (period === "weekly") { const d = new Date(now.getFullYear(), now.getMonth(), now.getDate()); const dow = (d.getDay() + 6) % 7; d.setDate(d.getDate() - dow); since = d.getTime(); }
  else if (period === "monthly") { since = new Date(now.getFullYear(), now.getMonth(), 1).getTime(); }
  const users = loadUsers();
  const hosts = Object.keys(users).filter(function(k){ return users[k] && !users[k].deactivated; }).map(function(k){
    return { name: k, displayName: displayNameFor(k), avatar: users[k].avatar || "", level: levelFor(users[k].xp || 0), xp: users[k].xp || 0, livesHosted: users[k].livesHosted || 0, followers: (users[k].followers || []).length }; // V115: displayName — server-side resolve
  }).sort(function(a, b){ return (b.xp - a.xp) || (b.livesHosted - a.livesHosted); }).slice(0, 50);
  const bySender = {};
  giftLogCache.forEach(function(g){
    if (!g || !g.from) return;
    if ((g.time || 0) < since) return;
    const key = g.from.toLowerCase();
    if (!bySender[key]) bySender[key] = { name: g.from, total: 0, count: 0 };
    bySender[key].total += g.cost || 0;
    bySender[key].count += 1;
  });
  const gifters = Object.keys(bySender).map(function(k){
    const e = bySender[k];
    return { name: e.name, displayName: displayNameFor(e.name), avatar: avatarFor(e.name), level: levelForUser(e.name), total: e.total, count: e.count }; // V115: displayName — server-side resolve
  }).sort(function(a, b){ return (b.total - a.total) || (b.count - a.count); }).slice(0, 50);
  const fans = Object.keys(users).filter(function(k){ return users[k] && !users[k].deactivated; }).map(function(k){
    return { name: k, displayName: displayNameFor(k), avatar: users[k].avatar || "", level: levelFor(users[k].xp || 0), followers: (users[k].followers || []).length, following: (users[k].following || []).length }; // V115: displayName — server-side resolve
  }).sort(function(a, b){ return (b.followers - a.followers); }).slice(0, 50);
  sendJSON(res, 200, { ok: true, period: period, hosts: hosts, gifters: gifters, fans: fans });
}

// v73: Invite Friends — referral code, link, referred users, reward status.
// Reward sirf tab milta hai jab referred user apni pehli live host kare (verified condition).
function handleGetReferral(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const name = (q.name || "").trim();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Name is required." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  const code = String(users[key].id || "");
  const referred = Object.keys(users).filter(function(k){ return users[k] && users[k].referredBy && users[k].referredBy.toLowerCase() === key.toLowerCase(); }).map(function(k){
    return { name: k, rewarded: !!users[k].refRewarded, livesHosted: users[k].livesHosted || 0 };
  });
  sendJSON(res, 200, { ok: true, code: code, referred: referred });
}
function handleRegister(data, res) {
  const name = typeof data.name === "string" ? data.name.trim() : "";
  if (maintenanceActive() && name.toLowerCase() !== APP_OWNER) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); // V97: maintenance mein naye signups band (owner kabhi band nahi)
  const password = typeof data.password === "string" ? data.password : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (name.length > 30) return sendJSON(res, 400, { ok: false, error: "Name must be 30 characters or less." });
  if (password.length < 4) return sendJSON(res, 400, { ok: false, error: "Password kam se kam 4 harf ka ho." });
  const users = loadUsers();
  const taken = Object.keys(users).some((k) => k.toLowerCase() === name.toLowerCase());
  if (taken) return sendJSON(res, 400, { ok: false, error: "This name is already taken — choose another name or log in." });
  users[name] = { pass: hashPassword(password), created: new Date().toISOString(), id: makeUserId(users), displayName: name, idChanged: false, banned: false, coins: WELCOME_COINS, beans: 0, giftsReceived: 0, lastClaim: "", followers: [], following: [], country: "", city: "", locationOn: false, xp: 0, livesHosted: 0, privateAccount: false, allowFollow: true, hideOnline: false, hideActive: false, dndStrangers: false, lastSeen: Date.now() };
  // v73: referral — agar invite code (referrer ka numeric ID) diya gaya ho to record karein.
  const refCode = typeof data.ref === "string" ? data.ref.trim() : "";
  if (refCode) {
    const refKey = Object.keys(users).find(function(k){ return users[k] && String(users[k].id || "") === refCode && k.toLowerCase() !== name.toLowerCase(); });
    if (refKey) users[name].referredBy = refKey;
  }
  if (!saveUsers(users)) {
    delete users[name];
    return sendJSON(res, 500, { ok: false, error: "Account could not be saved — please try again." });
  }
  sendJSON(res, 200, { ok: true, name: name, id: users[name].id });
}

function handleLogin(req, data, res) { // V100: req bhi — user login rate limit (IP) ke liye
  const name = typeof data.name === "string" ? data.name.trim() : "";
  const password = typeof data.password === "string" ? data.password : "";
  if (!name || !password) return sendJSON(res, 400, { ok: false, error: "Please enter your name and password." });
  if (userLoginBlocked(req, name, res)) return; // V100: 5 ghalat koshishein → 15 min 429
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry — banned check se pehle
  const key = Object.keys(users).find((k) => k.toLowerCase() === name.toLowerCase());
  if (!key) { userLoginFail(req, name); return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." }); }
  const _mb = maintenanceBlockFor(users, key); if (_mb) return sendJSON(res, 503, { ok: false, error: _mb, maintenance: true }); // V97: maintenance — owner kabhi band nahi
  if (!verifyPassword(password, users[key].pass)) { // V76-new: scrypt + legacy SHA-256 dono verify
    userLoginFail(req, name); // V100
    return sendJSON(res, 400, { ok: false, error: "Wrong password." });
  }
  userLoginOk(req, name); // V100: sahi password — counter clear
  if (users[key].deactivated) { // v73: deactivated account login nahi kar sakta
    return sendJSON(res, 400, { ok: false, error: "This account is deactivated. Contact support to reactivate it." });
  }
  if (users[key].banned) { // v77: banned account login nahi kar sakta
    return sendJSON(res, 400, { ok: false, error: "This account has been banned by the admin." });
  }
  // V76-new: legacy SHA-256 hash ko pehli kamyab login par scrypt mein upgrade kar dein (password wahi rehta hai).
  if (isLegacyHash(users[key].pass)) users[key].pass = hashPassword(password);
  if (normalizeUser(users[key], users)) saveUsers(users); // v12: purane user ko wallet dein
  users[key].lastSeen = Date.now(); saveUsers(users); // v17: online status ke liye
  sendJSON(res, 200, { ok: true, name: key });
}

// v8: Block / Report — register/login jaisi hi validation.
const REPORT_REASONS = ["spam", "abuse", "bad content", "fake", "other"];

function blockTargetError(name, target) {
  if (!name) return "Please enter a name.";
  if (name.length > 30) return "Name must be 30 characters or less.";
  if (!target) return "Please enter the name to block.";
  if (target.length > 30) return "Name must be 30 characters or less.";
  if (name.toLowerCase() === target.toLowerCase()) return "You cannot block yourself.";
  return null;
}

function handleBlock(data, res) {
  const name = cleanName(data.name);
  const target = cleanName(data.target);
  const err = blockTargetError(name, target);
  if (err) return sendJSON(res, 400, { ok: false, error: err });
  if (!addBlock(name, target)) return sendJSON(res, 500, { ok: false, error: "Block could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, blocked: blocksListOf(name) });
}

function handleUnblock(data, res) {
  const name = cleanName(data.name);
  const target = cleanName(data.target);
  const err = blockTargetError(name, target);
  if (err) return sendJSON(res, 400, { ok: false, error: err });
  if (!removeBlock(name, target)) return sendJSON(res, 500, { ok: false, error: "Unblock could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, blocked: blocksListOf(name) });
}

function handleGetBlocks(req, res) {
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const name = cleanName(new URLSearchParams(q).get("name") || "");
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  sendJSON(res, 200, { ok: true, blocked: blocksListOf(name) });
}

function handleReport(data, res) {
  const name = cleanName(data.name);
  const target = cleanName(data.target);
  const reason = typeof data.reason === "string" ? data.reason.trim() : "";
  const text = typeof data.text === "string" ? data.text.trim() : "";
  const room = typeof data.room === "string" ? data.room.trim().slice(0, 60) : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (name.length > 30) return sendJSON(res, 400, { ok: false, error: "Name must be 30 characters or less." });
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter who to report." });
  if (target.length > 30) return sendJSON(res, 400, { ok: false, error: "Name must be 30 characters or less." });
  if (name.toLowerCase() === target.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "You cannot report yourself." });
  if (!REPORT_REASONS.includes(reason)) return sendJSON(res, 400, { ok: false, error: "Report ki wajah chunein." });
  if (text.length > 200) return sendJSON(res, 400, { ok: false, error: "Report must be 200 characters or less." });
  const reports = loadReports();
  reports.push({ id: "rep_" + Date.now().toString(36) + Math.floor(Math.random() * 1000), by: name, target: target, reason: reason, text: text, room: room, time: new Date().toISOString() });
  if (reports.length > 500) reports.splice(0, reports.length - 500);
  if (!saveReports(reports)) return sendJSON(res, 500, { ok: false, error: "Report could not be saved — please try again." });
  sendJSON(res, 200, { ok: true });
}

// Reports screen ke liye — v1 mein koi bhi logged-in user dekh sakta hai.
function handleGetReports(req, res) {
  const reports = loadReports().slice().reverse().slice(0, 100).map(function(r){ return Object.assign({}, r, { byDisplayName: displayNameFor(r.by || ""), targetDisplayName: displayNameFor(r.target || "") }); }); // V115: display names — server-side resolve
  sendJSON(res, 200, { ok: true, reports: reports });
}

// ===== V76-new: Complete Authentication + Single Admin Owner =====
// Purane accounts bilkul mehfooz rehte hain — migrate sirf fields ADD karta hai, kuch delete nahi karta.
// Database backup: server shuru hote hi (roz ek dafa) DATA_DIR/backups/ mein saari .json files ki copy banti hai.

// --- Database backup (roz ek dafa, server start par) ---
// V103 F6: newest 30 daily backup dirs rakhein, purane delete karein.
function pruneBackups() {
  try {
    if (!fs.existsSync(BACKUP_DIR)) return;
    const dirs = fs.readdirSync(BACKUP_DIR).filter(function(d){ try { return fs.statSync(path.join(BACKUP_DIR, d)).isDirectory(); } catch (e) { return false; } }).sort();
    if (dirs.length <= 30) return;
    dirs.slice(0, dirs.length - 30).forEach(function(d){ try { fs.rmSync(path.join(BACKUP_DIR, d), { recursive: true, force: true }); } catch (e) {} });
    console.log("V103: old backups pruned, kept newest 30");
  } catch (e) {}
}
function backupDatabase() {
  try {
    const today = new Date().toISOString().slice(0, 10);
    fs.mkdirSync(BACKUP_DIR, { recursive: true });
    const existing = fs.readdirSync(BACKUP_DIR).filter((d) => d.indexOf(today) === 0).sort();
    if (existing.length) {
      // V103 F5: aaj ka backup hai, lekin boot ke baad bani/badel gayi file us mein nahi ya purani hai —
      // jo store file ab hai aur aaj ke backup mein nahi YA badal gayi hai, use ab copy karein (backup aaj ka mirror rahe).
      const dir = path.join(BACKUP_DIR, existing[existing.length - 1]);
      let added = false;
      const copyIfNewOrChanged = function(src, dst){
        try {
          if (!fs.existsSync(dst)) { fs.copyFileSync(src, dst); return true; }
          const a = fs.readFileSync(src), b = fs.readFileSync(dst);
          if (!a.equals(b)) { fs.copyFileSync(src, dst); return true; }
        } catch (e) {}
        return false;
      };
      STORE_FILES.forEach((f) => {
        const src = path.join(DATA_DIR, f);
        if (fs.existsSync(src) && copyIfNewOrChanged(src, path.join(dir, f))) added = true;
      });
      ["avatars", "covers"].forEach((d) => {
        const src = path.join(DATA_DIR, d);
        if (fs.existsSync(src)) {
          const dst = path.join(dir, d);
          fs.mkdirSync(dst, { recursive: true });
          fs.readdirSync(src).forEach((f) => { if (copyIfNewOrChanged(path.join(src, f), path.join(dst, f))) added = true; });
        }
      });
      if (added) console.log("V103: database backup updated:", dir);
      pruneBackups();
      return added;
    }
    const stamp = today + "-" + new Date().toISOString().slice(11, 19).replace(/:/g, "");
    const dir = path.join(BACKUP_DIR, stamp);
    fs.mkdirSync(dir, { recursive: true });
    STORE_FILES.forEach((f) => { // V93: moderation log bhi backup mein; V94: gift catalog + VIP plans bhi; V96: notifications + inbox bhi; V97: app settings + legal + settings log bhi; V99: push tokens bhi
      const src = path.join(DATA_DIR, f);
      if (fs.existsSync(src)) { try { fs.copyFileSync(src, path.join(dir, f)); } catch (e) {} }
    });
    ["avatars", "covers"].forEach((d) => {
      const src = path.join(DATA_DIR, d);
      if (fs.existsSync(src)) {
        const dst = path.join(dir, d);
        fs.mkdirSync(dst, { recursive: true });
        fs.readdirSync(src).forEach((f) => { try { fs.copyFileSync(path.join(src, f), path.join(dst, f)); } catch (e) {} });
      }
    });
    console.log("V76-new: database backup saved:", dir);
    pruneBackups();
    return true;
  } catch (e) { console.error("V76-new: database backup failed:", e.message); return false; }
}

// --- Email / OTP helpers ---
function cleanEmail(s) { return typeof s === "string" ? s.trim().toLowerCase() : ""; }
function isValidEmail(e) { return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e); }
function ageFromDob(dob) {
  if (typeof dob !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(dob)) return -1;
  const d = new Date(dob + "T00:00:00");
  if (isNaN(d.getTime()) || d > new Date()) return -1;
  const now = new Date();
  let age = now.getFullYear() - d.getFullYear();
  const m = now.getMonth() - d.getMonth();
  if (m < 0 || (m === 0 && now.getDate() < d.getDate())) age--;
  return age;
}
// V77: picture ke password rules — naye password (signup + reset) ke liye.
// Purane account ka login password is se nahi badalta — legacy login waisa hi chalta hai.
function isStrongPassword(p) {
  if (typeof p !== "string" || p.length < 8) return "Password must be at least 8 characters.";
  if (!/[A-Z]/.test(p)) return "Password needs at least one uppercase letter.";
  if (!/[0-9]/.test(p)) return "Password needs at least one number.";
  return "";
}
function isValidChosenId(id) { return /^[A-Za-z0-9]{3,20}$/.test(id); }
function chosenIdTaken(users, id) {
  const low = String(id).toLowerCase();
  return Object.keys(users).some(function(k){ return users[k] && (k.toLowerCase() === low || String(users[k].id || "").toLowerCase() === low); });
}
// V77: signup mein age seedha dropdown se aati hai; purana DOB tareeqa bhi chalta rahe.
function signupAge(data, dob) {
  const a = parseInt(data && data.age, 10);
  if (!isNaN(a) && a > 0) return a;
  return ageFromDob(typeof dob === "string" ? dob : "");
}
function loadOtps() { try { const o = JSON.parse(fs.readFileSync(OTPS_FILE, "utf8")); return o && typeof o === "object" ? o : {}; } catch (e) { return {}; } }
function saveOtps(o) { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(OTPS_FILE, JSON.stringify(o)); return true; } catch (e) { console.error("otps.json save nahi hua:", e.message); return false; } }
// V81: demo code POORI TARAH KHATAM — koi provider set nahi ho to code kabhi screen par nahi bheja jata,
// balkay saaf error aata hai ("Email sending is not set up yet"). Production mein code dikhana band.
// Resend: Railway variable RESEND_API_KEY (API key kabhi frontend JavaScript mein nahi aati).
// From: RESEND_FROM variable, warna "Chai Live <onboarding@resend.dev>".
// NOTE: onboarding@resend.dev sirf Resend account ki APNI email ko bhejta hai —
// sab users ko OTP bhejne ke liye Resend mein verified domain chahiye (DNS records).
// Agar domain verify nahi hai to Resend 403 deta hai aur code WAPIS NAHI bheja jata.
// V84: ToolZone-style branded OTP email — dark navy header + gold Chai Live logo,
// bada code, expiry + ignore lines, footer link. Brevo aur Resend DONO isi ko use karte hain
// (ek hi design, do providers). Gmail-safe: table layout + inline styles, koi external image nahi.
function otpEmailHtml(code, purpose) {
  const action = purpose === "forgot"
    ? "Use this code to reset your Chai Live password. It expires in 10 minutes."
    : "Use this code to create your Chai Live account. It expires in 10 minutes.";
  return "<div style=\"background:#f2f4f7;padding:24px 12px;font-family:Arial,Helvetica,sans-serif;\">"
    + "<table role=\"presentation\" width=\"100%\" cellpadding=\"0\" cellspacing=\"0\" style=\"max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;overflow:hidden;\">"
    + "<tr><td style=\"background:#0d1b2e;padding:32px 24px 28px;text-align:center;\">"
    + "<div style=\"width:56px;height:56px;margin:0 auto 12px;border:2px solid #d4a017;border-radius:14px;line-height:56px;font-size:30px;font-weight:800;color:#d4a017;\">C</div>"
    + "<div style=\"font-size:24px;font-weight:800;color:#ffffff;letter-spacing:0.5px;\">Chai Live</div>"
    + "</td></tr>"
    + "<tr><td style=\"padding:32px 28px 12px;color:#1a1a1a;font-size:16px;line-height:1.6;\">"
    + "<p style=\"margin:0 0 12px;\">Hello,</p>"
    + "<p style=\"margin:0 0 20px;\">Your Chai Live verification code is:</p>"
    + "<p style=\"margin:0 0 20px;text-align:center;font-size:36px;font-weight:800;letter-spacing:10px;color:#0d1b2e;\">" + code + "</p>"
    + "<p style=\"margin:0 0 12px;\">" + action + "</p>"
    + "<p style=\"margin:0;\">If you did not ask for this code, just ignore this email &mdash; your account is safe.</p>"
    + "</td></tr>"
    + "<tr><td style=\"padding:20px 28px 28px;text-align:center;color:#8a8f98;font-size:13px;\">"
    + "Chai Live &mdash; <a href=\"https://chai-live.up.railway.app/\" style=\"color:#8a8f98;\">https://chai-live.up.railway.app/</a>"
    + "</td></tr>"
    + "</table></div>";
}
function sendOtpEmailViaResend(email, code, purpose) {
  const apiKey = process.env.RESEND_API_KEY || "";
  if (!apiKey) return null; // Resend set nahi — neeche SMTP dekhein
  const subject = purpose === "forgot" ? "Chai Live — Password reset code" : "Chai Live — Your verification code";
  const text = "Your Chai Live verification code is: " + code + "\n\nThis code expires in 10 minutes. If you did not request it, please ignore this email.";
  const html = otpEmailHtml(code, purpose);
  const base = (process.env.RESEND_API_URL || "https://api.resend.com").replace(/\/+$/, "");
  return fetch(base + "/emails", {
    method: "POST",
    headers: { "Authorization": "Bearer " + apiKey, "Content-Type": "application/json" },
    body: JSON.stringify({ from: process.env.RESEND_FROM || "Chai Live <onboarding@resend.dev>", to: [email], subject: subject, html: html, text: text })
  }).then(function(r){
    if (r.ok) {
      // V81: Resend ka message id log karein (Railway logs mein delivery check ke liye) — code/key kabhi log nahi hota.
      return r.text().then(function(t){
        let id = "";
        try { id = (JSON.parse(t) || {}).id || ""; } catch (e) {}
        console.log("Resend OTP email sent:", id || "(no id)");
        return { sent: true };
      });
    }
    return r.text().then(function(t){
      let msg = "";
      try { const j = JSON.parse(t); msg = (j && j.message) || ""; } catch (e) {}
      console.error("Resend OTP email failed:", r.status, msg || String(t).slice(0, 200));
      return { sent: false, error: "email_send_failed", status: r.status };
    });
  }).catch(function(e){ console.error("Resend OTP email failed:", e.message); return { sent: false, error: "email_send_failed" }; });
}
// V83: Brevo — Railway variable BREVO_API_KEY (API key kabhi frontend JavaScript mein nahi aati).
// Sender: BREVO_FROM variable, warna malikyounus825@gmail.com — Brevo mein verified sender hona chahiye
// (Brevo dashboard → Senders → Add sender → confirmation link par click). Bina verified sender ke Brevo 403 deta hai.
// Brevo API: POST https://api.brevo.com/v3/smtp/email, header "api-key", sender + to + subject + htmlContent + textContent.
// Success: 201 + messageId. Koi domain nahi chahiye, koi card nahi chahiye, 300 emails/day free hamesha.
function sendOtpEmailViaBrevo(email, code, purpose) {
  const apiKey = process.env.BREVO_API_KEY || "";
  if (!apiKey) return null; // Brevo set nahi — neeche Resend/SMTP dekhein
  const subject = purpose === "forgot" ? "Chai Live — Password reset code" : "Chai Live — Your verification code";
  const text = "Your Chai Live verification code is: " + code + "\n\nThis code expires in 10 minutes. If you did not request it, please ignore this email.";
  const html = otpEmailHtml(code, purpose);
  const base = (process.env.BREVO_API_URL || "https://api.brevo.com").replace(/\/+$/, "");
  return fetch(base + "/v3/smtp/email", {
    method: "POST",
    headers: { "api-key": apiKey, "Content-Type": "application/json", "Accept": "application/json" },
    body: JSON.stringify({ sender: { name: "Chai Live", email: process.env.BREVO_FROM || "malikyounus825@gmail.com" }, to: [{ email: email }], subject: subject, htmlContent: html, textContent: text })
  }).then(function(r){
    if (r.ok) {
      // V83: Brevo ka messageId log karein (Railway logs mein delivery check ke liye) — code/key kabhi log nahi hota.
      return r.text().then(function(t){
        let id = "";
        try { id = (JSON.parse(t) || {}).messageId || ""; } catch (e) {}
        console.log("Brevo OTP email sent:", id || "(no id)");
        return { sent: true };
      });
    }
    return r.text().then(function(t){
      let msg = "";
      try { const j = JSON.parse(t); msg = (j && j.message) || ""; } catch (e) {}
      console.error("Brevo OTP email failed:", r.status, msg || String(t).slice(0, 200));
      return { sent: false, error: "email_send_failed", status: r.status };
    });
  }).catch(function(e){ console.error("Brevo OTP email failed:", e.message); return { sent: false, error: "email_send_failed" }; });
}
function sendOtpEmail(email, code, purpose) {
  const viaBrevo = sendOtpEmailViaBrevo(email, code, purpose);
  if (viaBrevo) {
    return viaBrevo.then(function(r){
      if (r.sent) return r;
      // V83: Brevo fail ho to Resend/SMTP fallback (Resend sirf account ki apni email ko bhejta hai).
      return sendOtpEmailViaResendOrSmtp(email, code, purpose);
    });
  }
  return sendOtpEmailViaResendOrSmtp(email, code, purpose);
}
function sendOtpEmailViaResendOrSmtp(email, code, purpose) {
  const viaResend = sendOtpEmailViaResend(email, code, purpose);
  if (viaResend) return viaResend;
  const host = process.env.SMTP_HOST || "";
  const user = process.env.SMTP_USER || "";
  const pass = process.env.SMTP_PASS || "";
  if (!nodemailer || !host || !user || !pass) return Promise.resolve({ sent: false, error: "no_provider" }); // V81: demo code KHATAM — code kabhi wapas nahi bhejte
  let transporter;
  try {
    transporter = nodemailer.createTransport({
      host: host,
      port: parseInt(process.env.SMTP_PORT || "587", 10),
      secure: (process.env.SMTP_PORT || "587") === "465",
      auth: { user: user, pass: pass },
      // V82: Railway Free plan par outbound SMTP band hai — connection atak jata hai.
      // Timeout lagaya taake 2 minute atakne ke bajaye ~10 second mein saaf error aaye.
      connectionTimeout: 10000,
      greetingTimeout: 10000,
      socketTimeout: 20000,
    });
  } catch (e) { return Promise.resolve({ sent: false, error: e.message }); }
  const subject = purpose === "forgot" ? "Chai Live — Password reset code" : "Chai Live — Your verification code";
  const text = "Your Chai Live verification code is: " + code + "\n\nThis code expires in 10 minutes. If you did not request it, please ignore this email.";
  return transporter.sendMail({ from: process.env.SMTP_FROM || user, to: email, subject: subject, text: text })
    .then(function(){ return { sent: true }; })
    .catch(function(e){ console.error("OTP email failed:", e.message); return { sent: false, error: e.message }; });
}
function requestOtp(email, purpose) {
  email = cleanEmail(email);
  if (!isValidEmail(email)) return { ok: false, error: "Please enter a valid email address." };
  if (purpose !== "signup" && purpose !== "forgot" && purpose !== "link" && purpose !== "link-owner") return { ok: false, error: "Invalid request." }; // V119: link-owner — Owner Gmail link (signup/forgot/link se alag purpose, OTP cross-use nahi)
  const now = Date.now();
  const otps = loadOtps();
  const key = email + "|" + purpose;
  const rec = otps[key] || { sends: [], attempts: 0, code: "", expiresAt: 0, lastSentAt: 0, verified: false, verifyToken: "", verifyExpiresAt: 0 };
  rec.sends = (rec.sends || []).filter((t) => now - t < 60 * 60 * 1000);
  if (rec.sends.length >= OTP_MAX_SEND_PER_HOUR) return { ok: false, error: "Too many codes sent to this email. Please try again in an hour." };
  if (now - (rec.lastSentAt || 0) < OTP_RESEND_MS) {
    const waitSec = Math.ceil((OTP_RESEND_MS - (now - rec.lastSentAt)) / 1000);
    return { ok: false, error: "Please wait " + waitSec + " seconds before requesting a new code.", waitSec: waitSec };
  }
  rec.code = String(crypto.randomInt(100000, 1000000)); // V80: secure 6-digit OTP (crypto, Math.random nahi)
  rec.expiresAt = now + OTP_EXPIRY_MS; rec.attempts = 0; rec.verified = false; rec.verifyToken = ""; rec.verifyExpiresAt = 0;
  rec.sends.push(now); rec.lastSentAt = now;
  otps[key] = rec;
  saveOtps(otps);
  return { ok: true, code: rec.code };
}
function verifyOtpCode(email, code, purpose) {
  email = cleanEmail(email);
  const otps = loadOtps();
  const rec = otps[email + "|" + purpose];
  if (!rec || !rec.code) return { ok: false, error: "No code was sent to this email. Please request a new code." };
  if (Date.now() > rec.expiresAt) return { ok: false, error: "This code has expired. Please request a new code." };
  if ((rec.attempts || 0) >= OTP_MAX_ATTEMPTS) return { ok: false, error: "Too many wrong attempts. Please request a new code." };
  if (String(code).trim() !== rec.code) {
    rec.attempts = (rec.attempts || 0) + 1;
    saveOtps(otps);
    const left = OTP_MAX_ATTEMPTS - rec.attempts;
    return { ok: false, error: left > 0 ? "Wrong code. " + left + " attempt(s) left." : "Too many wrong attempts. Please request a new code." };
  }
  rec.verified = true;
  rec.code = ""; // V103: code ek dafa verify ho to dobara use NA ho — warna wahi code naye verifyToken mint karta rehta
  rec.verifyToken = crypto.randomBytes(16).toString("hex");
  rec.verifyExpiresAt = Date.now() + VERIFY_TOKEN_MS;
  saveOtps(otps);
  return { ok: true, verifyToken: rec.verifyToken };
}
function checkVerifyToken(email, token, purpose) {
  email = cleanEmail(email);
  if (!token || typeof token !== "string") return false;
  const rec = loadOtps()[email + "|" + purpose];
  if (!rec || !rec.verified || rec.verifyToken !== token) return false;
  if (Date.now() > (rec.verifyExpiresAt || 0)) return false;
  return true;
}
function consumeVerifyToken(email, purpose) {
  const otps = loadOtps();
  const key = cleanEmail(email) + "|" + purpose;
  if (otps[key]) { otps[key].verified = false; otps[key].verifyToken = ""; otps[key].code = ""; saveOtps(otps); }
}
function findUserByEmailOrName(users, identifier) {
  const id = typeof identifier === "string" ? identifier.trim() : "";
  if (!id) return null;
  const byEmail = Object.keys(users).find((k) => users[k] && typeof users[k].email === "string" && users[k].email && users[k].email.toLowerCase() === id.toLowerCase());
  if (byEmail) return byEmail;
  return findUserKey(users, id) || null;
}
function emailTakenBy(users, email) {
  email = cleanEmail(email);
  return Object.keys(users).find((k) => users[k] && typeof users[k].email === "string" && users[k].email && users[k].email.toLowerCase() === email) || null;
}

// --- Auth endpoints ---
function handleAuthCheckIdentifier(data, res) {
  const identifier = typeof data.identifier === "string" ? data.identifier.trim() : "";
  if (!identifier) return sendJSON(res, 400, { ok: false, error: "Please enter your email or username." });
  const users = loadUsers();
  const key = findUserByEmailOrName(users, identifier);
  if (key) return sendJSON(res, 200, { ok: true, status: "login", kind: isValidEmail(identifier) ? "email" : "username", name: key });
  if (isValidEmail(identifier)) return sendJSON(res, 200, { ok: true, status: "signup", kind: "email" });
  return sendJSON(res, 200, { ok: true, status: "signup", kind: "username", message: "No account with this name — please sign up with your email." });
}
function handleAuthSendOtp(data, res) {
  const email = cleanEmail(data.email);
  const purpose = typeof data.purpose === "string" ? data.purpose : "";
  if (maintenanceActive() && email !== OWNER_EMAIL) { const _u = loadUsers(); const _k = emailTakenBy(_u, email); if (!isOwnerKey(_u, _k)) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); } // V97: maintenance mein OTP band (owner kabhi band nahi)
  if (!isValidEmail(email)) return sendJSON(res, 400, { ok: false, error: "Please enter a valid email address." });
  const users = loadUsers();
  if (purpose === "signup" && emailTakenBy(users, email)) return sendJSON(res, 400, { ok: false, error: "This email is already registered — please log in instead." });
  if (purpose === "forgot" && !emailTakenBy(users, email)) return sendJSON(res, 400, { ok: false, error: "No account with this email. Please check the email or sign up first." });
  if (purpose === "link" && emailTakenBy(users, email)) return sendJSON(res, 400, { ok: false, error: "This email is already linked to an account." });
  const r = requestOtp(email, purpose);
  if (!r.ok) return sendJSON(res, 400, { ok: false, error: r.error, waitSec: r.waitSec || 0 });
  sendOtpEmail(email, r.code, purpose).then(function(result){
    if (result.sent) return sendJSON(res, 200, { ok: true, sent: true });
    // V81: code kabhi wapas nahi bhejte — fail par saaf error.
    if (result.error === "no_provider") return sendJSON(res, 502, { ok: false, error: "Email sending is not set up yet. Please add the Brevo API key in Railway." });
    return sendJSON(res, 502, { ok: false, error: "Could not send the email. Please check the email address and try again." });
  }).catch(function(){
    return sendJSON(res, 502, { ok: false, error: "Could not send the email. Please try again." });
  });
}
function handleAuthVerifyOtp(data, res) {
  const email = cleanEmail(data.email);
  const code = typeof data.code === "string" ? data.code : String(data.code || "");
  const purpose = typeof data.purpose === "string" ? data.purpose : "";
  if (!isValidEmail(email) || !code) return sendJSON(res, 400, { ok: false, error: "Please enter the 6-digit code." });
  const r = verifyOtpCode(email, code, purpose);
  if (!r.ok) return sendJSON(res, 400, { ok: false, error: r.error });
  sendJSON(res, 200, { ok: true, verifyToken: r.verifyToken });
}
function handleAuthSignup(data, res) {
  const email = cleanEmail(data.email);
  if (maintenanceActive() && email !== OWNER_EMAIL) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); // V97: maintenance mein signup band
  const password = typeof data.password === "string" ? data.password : "";
  const confirm = typeof data.confirmPassword === "string" ? data.confirmPassword : "";
  const displayName = typeof data.displayName === "string" ? data.displayName.trim() : "";
  const dob = typeof data.dob === "string" ? data.dob.trim() : "";
  const userId = typeof data.userId === "string" ? data.userId.trim() : ""; // V77: Choose User ID (optional)
  const verifyToken = typeof data.verifyToken === "string" ? data.verifyToken : "";
  if (!isValidEmail(email)) return sendJSON(res, 400, { ok: false, error: "Please enter a valid email address." });
  if (!checkVerifyToken(email, verifyToken, "signup")) return sendJSON(res, 400, { ok: false, error: "Please verify your email with the OTP code first." });
  const pwErr = isStrongPassword(password); // V77: picture ke rules (8+, uppercase, number)
  if (pwErr) return sendJSON(res, 400, { ok: false, error: pwErr });
  if (password !== confirm) return sendJSON(res, 400, { ok: false, error: "Passwords do not match." });
  if (!displayName) return sendJSON(res, 400, { ok: false, error: "Please enter your display name." });
  if (displayName.length > 30) return sendJSON(res, 400, { ok: false, error: "Display name must be 30 characters or less." });
  const age = signupAge(data, dob); // V77: age dropdown se (DOB optional)
  if (age < 0) return sendJSON(res, 400, { ok: false, error: "Please select your age." });
  if (age < MIN_SIGNUP_AGE) return sendJSON(res, 400, { ok: false, error: "You must be at least " + MIN_SIGNUP_AGE + " years old to sign up." });
  if (age > 120) return sendJSON(res, 400, { ok: false, error: "Please enter a valid age." });
  if (userId && !isValidChosenId(userId)) return sendJSON(res, 400, { ok: false, error: "User ID must be 3–20 English letters and/or numbers only." });
  const users = loadUsers();
  if (emailTakenBy(users, email)) return sendJSON(res, 400, { ok: false, error: "This email is already registered — please log in instead." });
  if (findUserKey(users, email)) return sendJSON(res, 400, { ok: false, error: "This email is already registered — please log in instead." });
  if (userId && chosenIdTaken(users, userId)) return sendJSON(res, 400, { ok: false, error: "This User ID is already taken — please choose another one." });
  const key = userId || email; // V77: chosen ID ho to wahi login naam/ID banta hai
  users[key] = { pass: hashPassword(password), created: new Date().toISOString(), id: userId || makeUserId(users), displayName: displayName, idChanged: false, banned: false, email: email, emailVerified: true, dob: dob, age: age, authProvider: "email", coins: WELCOME_COINS, beans: 0, giftsReceived: 0, lastClaim: "", followers: [], following: [], country: "", city: "", locationOn: false, xp: 0, livesHosted: 0, privateAccount: false, allowFollow: true, hideOnline: false, hideActive: false, dndStrangers: false, lastSeen: Date.now() };
  const refCode = typeof data.ref === "string" ? data.ref.trim() : "";
  if (refCode) {
    const refKey = Object.keys(users).find(function(k){ return users[k] && String(users[k].id || "") === refCode && k.toLowerCase() !== key.toLowerCase(); });
    if (refKey) users[key].referredBy = refKey;
  }
  if (!saveUsers(users)) { delete users[key]; return sendJSON(res, 500, { ok: false, error: "Account could not be saved — please try again." }); }
  consumeVerifyToken(email, "signup");
  sendJSON(res, 200, { ok: true, name: key, id: users[key].id, displayName: displayName });
}
function handleAuthLogin(req, data, res) { // V100: req bhi — user login rate limit (IP) ke liye
  const identifier = typeof data.identifier === "string" ? data.identifier.trim() : "";
  const password = typeof data.password === "string" ? data.password : "";
  if (!identifier || !password) return sendJSON(res, 400, { ok: false, error: "Please enter your email/username and password." });
  if (userLoginBlocked(req, identifier, res)) return; // V100: 5 ghalat koshishein → 15 min 429
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry — banned check se pehle
  const key = findUserByEmailOrName(users, identifier);
  if (!key) { userLoginFail(req, identifier); return sendJSON(res, 400, { ok: false, error: "No account with this email or username — please sign up first." }); }
  const _mb2 = maintenanceBlockFor(users, key); if (_mb2) return sendJSON(res, 503, { ok: false, error: _mb2, maintenance: true }); // V97: maintenance — owner kabhi band nahi
  if (!verifyPassword(password, users[key].pass)) { userLoginFail(req, identifier); return sendJSON(res, 400, { ok: false, error: "Wrong password." }); } // V100
  userLoginOk(req, identifier); // V100: sahi password — counter clear
  if (users[key].deactivated) return sendJSON(res, 400, { ok: false, error: "This account is deactivated. Contact support to reactivate it." });
  if (users[key].banned) return sendJSON(res, 400, { ok: false, error: "This account has been banned by the admin." });
  if (isLegacyHash(users[key].pass)) users[key].pass = hashPassword(password); // V76-new: legacy hash upgrade
  normalizeUser(users[key], users);
  users[key].lastSeen = Date.now(); saveUsers(users);
  sendJSON(res, 200, { ok: true, name: key, id: users[key].id, displayName: (users[key].displayName && users[key].displayName.trim()) ? users[key].displayName : key });
}
function handleAuthForgotSendOtp(data, res) {
  const email = cleanEmail(data.email);
  if (maintenanceActive() && email !== OWNER_EMAIL) { const _u = loadUsers(); const _k = emailTakenBy(_u, email); if (!isOwnerKey(_u, _k)) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); } // V97: maintenance mein forgot-OTP band
  if (!isValidEmail(email)) return sendJSON(res, 400, { ok: false, error: "Please enter a valid email address." });
  const users = loadUsers();
  if (!emailTakenBy(users, email)) return sendJSON(res, 400, { ok: false, error: "No account with this email. Please check the email or sign up first." });
  const r = requestOtp(email, "forgot");
  if (!r.ok) return sendJSON(res, 400, { ok: false, error: r.error, waitSec: r.waitSec || 0 });
  sendOtpEmail(email, r.code, "forgot").then(function(result){
    if (result.sent) return sendJSON(res, 200, { ok: true, sent: true });
    if (result.error === "no_provider") return sendJSON(res, 502, { ok: false, error: "Email sending is not set up yet. Please add the Brevo API key in Railway." });
    return sendJSON(res, 502, { ok: false, error: "Could not send the email. Please check the email address and try again." });
  }).catch(function(){
    return sendJSON(res, 502, { ok: false, error: "Could not send the email. Please try again." });
  });
}
function handleAuthResetPassword(data, res) {
  const email = cleanEmail(data.email);
  if (maintenanceActive() && email !== OWNER_EMAIL) { const _u = loadUsers(); const _k = emailTakenBy(_u, email); if (!isOwnerKey(_u, _k)) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); } // V97: maintenance mein password reset band
  const verifyToken = typeof data.verifyToken === "string" ? data.verifyToken : "";
  const newPassword = typeof data.newPassword === "string" ? data.newPassword : "";
  const confirm = typeof data.confirmPassword === "string" ? data.confirmPassword : "";
  if (!isValidEmail(email)) return sendJSON(res, 400, { ok: false, error: "Please enter a valid email address." });
  if (!checkVerifyToken(email, verifyToken, "forgot")) return sendJSON(res, 400, { ok: false, error: "Please verify the OTP code sent to your email first." });
  const pwErr = isStrongPassword(newPassword); // V77: picture ke rules
  if (pwErr) return sendJSON(res, 400, { ok: false, error: pwErr });
  if (newPassword !== confirm) return sendJSON(res, 400, { ok: false, error: "Passwords do not match." });
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry
  const key = emailTakenBy(users, email);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this email." });
  users[key].pass = hashPassword(newPassword);
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  consumeVerifyToken(email, "forgot");
  sendJSON(res, 200, { ok: true });
}
function handleAuthLinkEmail(data, res) {
  const name = cleanName(data.name);
  const password = typeof data.password === "string" ? data.password : "";
  const email = cleanEmail(data.email);
  const verifyToken = typeof data.verifyToken === "string" ? data.verifyToken : "";
  if (!name || !password) return sendJSON(res, 400, { ok: false, error: "Please log in first." });
  if (!isValidEmail(email)) return sendJSON(res, 400, { ok: false, error: "Please enter a valid email address." });
  if (!checkVerifyToken(email, verifyToken, "link")) return sendJSON(res, 400, { ok: false, error: "Please verify the OTP code sent to this email first." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  if (!verifyPassword(password, users[key].pass)) return sendJSON(res, 400, { ok: false, error: "Wrong password." });
  const taken = emailTakenBy(users, email);
  if (taken && taken.toLowerCase() !== key.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "This email is already linked to another account." });
  normalizeUser(users[key], users);
  users[key].email = email;
  users[key].emailVerified = true;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  consumeVerifyToken(email, "link");
  sendJSON(res, 200, { ok: true, email: email });
}
function emailTakenBy(users, email) {
  email = cleanEmail(email);
  // V119: email uniqueness — `email` field YA `linkedEmail` field (Owner Gmail link) dono check karein.
  // Is se koi bhi email do accounts par claim nahi ho sakta (signup / forgot / link / owner-link sab).
  return Object.keys(users).find((k) => users[k] && ((typeof users[k].email === "string" && users[k].email && users[k].email.toLowerCase() === email) || (typeof users[k].linkedEmail === "string" && users[k].linkedEmail && users[k].linkedEmail.toLowerCase() === email))) || null;
}

// ================= V119: Owner Account — Gmail Linking + Separate Admin Authentication =================
// DO SEPARATE credential systems — kabhi mix nahi:
//   A. Owner account (users.json key "younus", ID 922234535): Owner password (users[key].pass, scrypt)
//      + linkedEmail (OTP-verified Gmail, sirf isi record par, key/ID kabhi nahi badalta).
//   B. Admin Panel (admin.json): designated Admin Gmail (OWNER_EMAIL) + SEPARATE admin password hash
//      (admin.passHash, scrypt). Dono hashes alag stores mein — ek badalne se doosra kabhi nahi badalta.
// Migration requirement (inspection): Owner record mein aaj koi email field nahi hai (normalizeUser
// `email: ""` default karta hai) aur `linkedEmail` field aaj maujood nahi — V119 pehli dafa likhta hai.
// Admin password hash aaj se hi admin.json mein alag hai (handleAdminSetup/Login) — V119 sirf usay
// badalne ka owner-only tareeqa deta hai. Owner login bilkul waisa hi rehta hai (name + password).
// D1 NOT fixed: owner verification yahan bhi maujood owner-login/admin-session mechanism par hai.
const OWNER_VERIFY_MS = 10 * 60 * 1000; // V119: owner verify token 10 min (OTP verifyToken jaisa pattern)
const ownerVerifyTokens = {}; // token -> { key, expiresAt } (memory only — server restart par khatam)
function newOwnerToken(key) {
  const t = crypto.randomBytes(32).toString("hex");
  ownerVerifyTokens[t] = { key: key, expiresAt: Date.now() + OWNER_VERIFY_MS };
  return t;
}
function checkOwnerToken(token) {
  if (!token || typeof token !== "string") return null;
  const rec = ownerVerifyTokens[token];
  if (!rec) return null;
  if (Date.now() > (rec.expiresAt || 0)) { delete ownerVerifyTokens[token]; return null; }
  return rec.key;
}
function emailTakenAnywhere(users, email) { return emailTakenBy(users, email); } // V119: email + linkedEmail dono (upar dekhein)
function handleOwnerVerify(req, data, res) { // V119: Owner Settings unlock — owner password verify (server-side)
  const name = cleanName(data.name);
  const password = typeof data.password === "string" ? data.password : "";
  if (!name || !password) return sendJSON(res, 400, { ok: false, error: "Please enter your Owner password." });
  if (userLoginBlocked(req, name, res)) return; // V100 pattern: 5 ghalat koshishein → 15 min 429
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key || !isOwnerKey(users, key)) { userLoginFail(req, name); return sendJSON(res, 403, { ok: false, error: "Access denied. Only the app owner can open Owner Settings." }); }
  if (!verifyPassword(password, users[key].pass)) { userLoginFail(req, name); return sendJSON(res, 400, { ok: false, error: "Wrong password." }); }
  userLoginOk(req, name);
  const token = newOwnerToken(key);
  sendJSON(res, 200, { ok: true, ownerToken: token, id: users[key].id, name: key, linkedEmail: (typeof users[key].linkedEmail === "string" ? users[key].linkedEmail : "") });
}
function handleOwnerLinkSendOtp(req, data, res) { // V119: Owner Gmail link — OTP bhejein (Brevo, purpose "link-owner")
  const name = cleanName(data.name);
  const token = typeof data.ownerToken === "string" ? data.ownerToken : "";
  const email = cleanEmail(data.email);
  const key = checkOwnerToken(token);
  if (!key || key.toLowerCase() !== String(name || "").toLowerCase()) return sendJSON(res, 403, { ok: false, error: "Access denied. Please verify your Owner password first." });
  if (!isValidEmail(email)) return sendJSON(res, 400, { ok: false, error: "Please enter a valid Gmail address." });
  const users = loadUsers();
  if (!isOwnerKey(users, key)) return sendJSON(res, 403, { ok: false, error: "Access denied. Only the app owner can link a Gmail." });
  const taken = emailTakenAnywhere(users, email);
  if (taken && taken.toLowerCase() !== key.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "This email is already linked to another account." });
  if (taken && taken.toLowerCase() === key.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "This email is already linked to your Owner account." });
  const r = requestOtp(email, "link-owner");
  if (!r.ok) return sendJSON(res, 400, { ok: false, error: r.error, waitSec: r.waitSec || 0 });
  sendOtpEmail(email, r.code, "link-owner").then(function(result){
    if (result.sent) return sendJSON(res, 200, { ok: true, sent: true });
    if (result.error === "no_provider") return sendJSON(res, 502, { ok: false, error: "Email sending is not set up yet. Please add the Brevo API key in Railway." });
    return sendJSON(res, 502, { ok: false, error: "Could not send the email. Please check the email address and try again." });
  }).catch(function(){
    return sendJSON(res, 502, { ok: false, error: "Could not send the email. Please try again." });
  });
}
function handleOwnerLinkConfirm(req, data, res) { // V119: Owner Gmail link — OTP verify (backend) + link
  const name = cleanName(data.name);
  const token = typeof data.ownerToken === "string" ? data.ownerToken : "";
  const email = cleanEmail(data.email);
  const code = typeof data.code === "string" ? data.code : String(data.code || "");
  const currentPassword = typeof data.currentPassword === "string" ? data.currentPassword : "";
  const key = checkOwnerToken(token);
  if (!key || key.toLowerCase() !== String(name || "").toLowerCase()) return sendJSON(res, 403, { ok: false, error: "Access denied. Please verify your Owner password first." });
  if (!isValidEmail(email) || !code) return sendJSON(res, 400, { ok: false, error: "Please enter the 6-digit code." });
  const r = verifyOtpCode(email, code, "link-owner");
  if (!r.ok) return sendJSON(res, 400, { ok: false, error: r.error });
  const users = loadUsers();
  if (!isOwnerKey(users, key)) return sendJSON(res, 403, { ok: false, error: "Access denied. Only the app owner can link a Gmail." });
  const existing = (typeof users[key].linkedEmail === "string" ? users[key].linkedEmail : "");
  if (existing && existing.toLowerCase() !== email) { // V119: Gmail CHANGE — naya OTP + current Owner password dono lazmi
    if (!verifyPassword(currentPassword, users[key].pass)) return sendJSON(res, 400, { ok: false, error: "Wrong current Owner password." });
  }
  const taken = emailTakenAnywhere(users, email);
  if (taken && taken.toLowerCase() !== key.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "This email is already linked to another account." });
  users[key].linkedEmail = email; // V119: users.json KEY aur ID kabhi nahi badalte — sirf naya field likhta hai
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  consumeVerifyToken(email, "link-owner");
  sendJSON(res, 200, { ok: true, linkedEmail: email });
}
function handleOwnerChangePassword(req, data, res) { // V119: Change Owner Account Password — Admin password ko kabhi nahi chhoota
  const name = cleanName(data.name);
  const token = typeof data.ownerToken === "string" ? data.ownerToken : "";
  const currentPassword = typeof data.currentPassword === "string" ? data.currentPassword : "";
  const newPassword = typeof data.newPassword === "string" ? data.newPassword : "";
  const confirm = typeof data.confirmPassword === "string" ? data.confirmPassword : "";
  const key = checkOwnerToken(token);
  if (!key || key.toLowerCase() !== String(name || "").toLowerCase()) return sendJSON(res, 403, { ok: false, error: "Access denied. Please verify your Owner password first." });
  const users = loadUsers();
  if (!isOwnerKey(users, key)) return sendJSON(res, 403, { ok: false, error: "Access denied. Only the app owner can change the Owner password." });
  if (!verifyPassword(currentPassword, users[key].pass)) return sendJSON(res, 400, { ok: false, error: "Wrong current Owner password." });
  const pwErr = isStrongPassword(newPassword); // V77 rules: 8+, uppercase, number
  if (pwErr) return sendJSON(res, 400, { ok: false, error: pwErr });
  if (newPassword !== confirm) return sendJSON(res, 400, { ok: false, error: "Passwords do not match." });
  users[key].pass = hashPassword(newPassword); // V119: SIRF users.json Owner record — admin.json kabhi nahi likhta
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  sendJSON(res, 200, { ok: true });
}
function handleAdminSecurity(req, res) { // V119: Admin Settings — designated Admin Gmail (read-only display, owner-only)
  const s = requireAdminToken(req, null, res);
  if (!s) return;
  sendJSON(res, 200, { ok: true, adminEmail: OWNER_EMAIL }); // V119: sirf email — kabhi SMTP/App password/API secret nahi
}
function handleAdminChangePassword(req, data, res) { // V119: Change Admin Panel Password — Owner password ko kabhi nahi chhoota
  const s = requireAdminToken(req, data, res);
  if (!s) return;
  const currentPassword = typeof data.currentPassword === "string" ? data.currentPassword : "";
  const newPassword = typeof data.newPassword === "string" ? data.newPassword : "";
  const confirm = typeof data.confirmPassword === "string" ? data.confirmPassword : "";
  const revokeOthers = data.revokeOtherSessions === true || data.revokeOtherSessions === "true";
  const admin = loadAdmin();
  if (!admin) return sendJSON(res, 400, { ok: false, error: "Admin account is not set up yet." });
  if (!verifyPassword(currentPassword, admin.passHash)) return sendJSON(res, 400, { ok: false, error: "Wrong current Admin password." });
  const pwErr = isStrongPassword(newPassword); // V77 rules: 8+, uppercase, number
  if (pwErr) return sendJSON(res, 400, { ok: false, error: pwErr });
  if (newPassword !== confirm) return sendJSON(res, 400, { ok: false, error: "Passwords do not match." });
  admin.passHash = hashPassword(newPassword); // V119: SIRF admin.json — users.json Owner record kabhi nahi likhta
  if (!saveAdmin(admin)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  let revoked = 0;
  if (revokeOthers) { // V119: current session bachayein, baaki saare admin sessions revoke karein
    const auth = adminAuthFrom(req, data);
    Object.keys(adminSessions).forEach(function(k){ if (adminSessions[k] && adminSessions[k].email === OWNER_EMAIL && k !== auth.token) { delete adminSessions[k]; revoked++; } });
    saveAdminSessions();
  }
  sendJSON(res, 200, { ok: true, revoked: revoked });
}
// Google ID token verify (Google ke tokeninfo endpoint se — koi extra dependency nahi).
function verifyGoogleIdToken(idToken) {
  return new Promise(function(resolve){
    if (!GOOGLE_CLIENT_ID) return resolve({ ok: false, error: "Google sign-in is not set up yet. Please add the Google Client ID." });
    if (!idToken || typeof idToken !== "string") return resolve({ ok: false, error: "Invalid Google sign-in. Please try again." });
    const url = "https://oauth2.googleapis.com/tokeninfo?id_token=" + encodeURIComponent(idToken);
    https.get(url, function(r){
      let body = "";
      r.on("data", function(c){ body += c; });
      r.on("end", function(){
        try {
          const info = JSON.parse(body);
          if (!info || !info.email) return resolve({ ok: false, error: "Google sign-in failed. Please try again." });
          if (info.aud !== GOOGLE_CLIENT_ID) return resolve({ ok: false, error: "Google sign-in failed (wrong app). Please try again." });
          if (info.email_verified !== "true" && info.email_verified !== true) return resolve({ ok: false, error: "Your Google email is not verified." });
          if (info.exp && parseInt(info.exp, 10) * 1000 < Date.now()) return resolve({ ok: false, error: "Google sign-in expired. Please try again." });
          return resolve({ ok: true, email: String(info.email).toLowerCase(), name: info.name || "", picture: info.picture || "" });
        } catch (e) { return resolve({ ok: false, error: "Google sign-in failed. Please try again." }); }
      });
    }).on("error", function(){ return resolve({ ok: false, error: "Could not reach Google. Please check your connection and try again." }); });
  });
}
function handleAuthGoogle(data, res) {
  const idToken = typeof data.idToken === "string" ? data.idToken : "";
  verifyGoogleIdToken(idToken).then(function(v){
    if (!v.ok) return sendJSON(res, 400, { ok: false, error: v.error });
    const users = loadUsers();
    const key = emailTakenBy(users, v.email);
    if (key) {
      const _mbg = maintenanceBlockFor(users, key); if (_mbg) return sendJSON(res, 503, { ok: false, error: _mbg, maintenance: true }); // V97: maintenance — owner kabhi band nahi
      if (users[key].banned) return sendJSON(res, 400, { ok: false, error: "This account has been banned by the admin." });
      if (users[key].deactivated) return sendJSON(res, 400, { ok: false, error: "This account is deactivated. Contact support to reactivate it." });
      normalizeUser(users[key], users);
      users[key].lastSeen = Date.now(); saveUsers(users);
      return sendJSON(res, 200, { ok: true, existing: true, name: key, id: users[key].id, displayName: (users[key].displayName && users[key].displayName.trim()) ? users[key].displayName : key });
    }
    if (maintenanceActive() && v.email.toLowerCase() !== OWNER_EMAIL) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); // V97: maintenance mein naya Google signup band
    return sendJSON(res, 200, { ok: true, needsSetup: true, email: v.email, googleName: v.name, googlePicture: v.picture });
  }).catch(function(){ return sendJSON(res, 500, { ok: false, error: "Google sign-in failed. Please try again." }); });
}
function handleAuthGoogleComplete(data, res) {
  const idToken = typeof data.idToken === "string" ? data.idToken : "";
  const displayName = typeof data.displayName === "string" ? data.displayName.trim() : "";
  const dob = typeof data.dob === "string" ? data.dob.trim() : "";
  const userId = typeof data.userId === "string" ? data.userId.trim() : ""; // V77: Choose User ID (optional)
  if (!displayName) return sendJSON(res, 400, { ok: false, error: "Please enter your display name." });
  if (displayName.length > 30) return sendJSON(res, 400, { ok: false, error: "Display name must be 30 characters or less." });
  const age = signupAge(data, dob); // V77: age dropdown se (DOB optional)
  if (age < 0) return sendJSON(res, 400, { ok: false, error: "Please select your age." });
  if (age < MIN_SIGNUP_AGE) return sendJSON(res, 400, { ok: false, error: "You must be at least " + MIN_SIGNUP_AGE + " years old to sign up." });
  if (age > 120) return sendJSON(res, 400, { ok: false, error: "Please enter a valid age." });
  if (userId && !isValidChosenId(userId)) return sendJSON(res, 400, { ok: false, error: "User ID must be 3–20 English letters and/or numbers only." });
  verifyGoogleIdToken(idToken).then(function(v){
    if (!v.ok) return sendJSON(res, 400, { ok: false, error: v.error });
    if (maintenanceActive() && v.email.toLowerCase() !== OWNER_EMAIL) return sendJSON(res, 503, { ok: false, error: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance. Please try again soon.", maintenance: true }); // V97: maintenance mein Google signup band
    const users = loadUsers();
    if (emailTakenBy(users, v.email) || findUserKey(users, v.email)) return sendJSON(res, 400, { ok: false, error: "This Google account is already registered — please log in instead." });
    if (userId && chosenIdTaken(users, userId)) return sendJSON(res, 400, { ok: false, error: "This User ID is already taken — please choose another one." });
    // Google se account banta hai — password nahi hota (login hamesha Google se). Random hash rakhein taake password login na ho.
    const key = userId || v.email; // V77: chosen ID ho to wahi login naam/ID banta hai
    users[key] = { pass: hashPassword(crypto.randomBytes(24).toString("hex")), created: new Date().toISOString(), id: userId || makeUserId(users), displayName: displayName, idChanged: false, banned: false, email: v.email, emailVerified: true, dob: dob, age: age, authProvider: "google", avatar: v.picture || "", coins: WELCOME_COINS, beans: 0, giftsReceived: 0, lastClaim: "", followers: [], following: [], country: "", city: "", locationOn: false, xp: 0, livesHosted: 0, privateAccount: false, allowFollow: true, hideOnline: false, hideActive: false, dndStrangers: false, lastSeen: Date.now() };
    if (!saveUsers(users)) { delete users[key]; return sendJSON(res, 500, { ok: false, error: "Account could not be saved — please try again." }); }
    sendJSON(res, 200, { ok: true, name: key, id: users[key].id, displayName: displayName });
  }).catch(function(){ return sendJSON(res, 500, { ok: false, error: "Google sign-in failed. Please try again." }); });
}

// --- Single Admin Owner System (V76-new) ---
// Admin Panel SIRF owner ka hai. Owner ki pehchan: OWNER_EMAIL + admin password (admin.json).
// Admin login normal user login se bilkul alag hai — alag screen, alag session token, alag auth.
function loadAdmin() { try { const a = JSON.parse(fs.readFileSync(ADMIN_FILE, "utf8")); return a && typeof a === "object" ? a : null; } catch (e) { return null; } }
function saveAdmin(a) { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(ADMIN_FILE, JSON.stringify(a)); try { backupDatabase(); } catch (e) {} return true; } catch (e) { console.error("admin.json save nahi hua:", e.message); return false; } }
// V90: admin sessions disk par mehfooz (DATA_DIR/admin-sessions.json) — server restart
// (deploy / Railway sleep-wake) par owner ka session nahi tootta. Pehle sirf memory mein tha:
// restart par token dead ho jata tha aur panel ke saare tabs "Admin only." dikhate the.
// V92: session PERMANENT hai — koi expiry nahi. Purane (V90/V91) sessions jin ki expiry
// likhi hai, load par permanent kar diye jate hain; sirf pehle se expired ya kharab
// entries delete hoti hain. Logout par file se bhi delete hota hai.
const ADMIN_SESSIONS_FILE = path.join(DATA_DIR, "admin-sessions.json");
function loadAdminSessions() {
  try {
    const s = JSON.parse(fs.readFileSync(ADMIN_SESSIONS_FILE, "utf8"));
    if (!s || typeof s !== "object" || Array.isArray(s)) return {};
    const now = Date.now();
    let pruned = false;
    Object.keys(s).forEach(function(k){
      if (!s[k] || !s[k].email) { delete s[k]; pruned = true; }
      else if (s[k].expiresAt && s[k].expiresAt <= now) { delete s[k]; pruned = true; } // pehle se expired — delete
      else if (s[k].expiresAt) { s[k].expiresAt = null; pruned = true; } // V92: purana session bhi permanent
    });
    if (pruned) { try { fs.writeFileSync(ADMIN_SESSIONS_FILE, JSON.stringify(s)); } catch (e) {} }
    return s;
  } catch (e) { return {}; }
}
function saveAdminSessions() { try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(ADMIN_SESSIONS_FILE, JSON.stringify(adminSessions)); try { backupDatabase(); } catch (e) {} return true; } catch (e) { console.error("admin-sessions.json save nahi hua:", e.message); return false; } }
const adminSessions = loadAdminSessions(); // token -> { email, createdAt, expiresAt: null = permanent (V92) } (V90: disk se load — restart-proof)
// V102: Persistent admin login — HTTP-only cookies + refresh-token rotation.
// ROOT CAUSE (Phase 1, local proof): server sessions pehle se disk par mehfooz thay
// (restart-proof — 2 restarts par wahi token verify hua), lekin CLIENT har verify
// failure (server down / Railway sleep-wake / 502 HTML) par localStorage token DELETE
// kar deta tha — server session zinda rehta tha, client ke paas token nahi bachta tha.
// Is liye deploy/restart ke baad owner logout dikhta tha. Fix: token ab localStorage
// mein nahi — httpOnly cookies mein hai; network fail par kuch delete nahi hota;
// access cookie silent refresh se renew hoti hai. Sessions ab bhi permanent hain
// (V92: logout/revoke tak) — koi 24h expiry nahi. Koi per-boot secret nahi — tokens
// random hain aur server-side store mein validate hote hain (JWT nahi).
const ADMIN_ACCESS_COOKIE = "chai_admin";
const ADMIN_REFRESH_COOKIE = "chai_refresh";
const ADMIN_ACCESS_MS = 15 * 60 * 1000; // access cookie 15 min idle — refresh se renew
const ADMIN_REFRESH_MAX_AGE_S = 365 * 24 * 60 * 60; // refresh cookie 1 saal
const ADMIN_REFRESH_GRACE_MS = 60 * 1000; // rotation race ke liye purana refresh 60s tak chalta hai
let lastAdminSessionsSave = 0;
function sha256Hex(s){ try { return crypto.createHash("sha256").update(String(s)).digest("hex"); } catch (e) { return ""; } }
function parseAdminCookies(req){
  var out = {};
  try {
    var raw = (req && req.headers && req.headers.cookie) || "";
    raw.split(";").forEach(function(part){
      var i = part.indexOf("=");
      if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
    });
  } catch (e) {}
  return out;
}
function adminReqIsHttps(req){
  try {
    if (req && req.headers && String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https") return true;
    if (req && req.socket && req.socket.encrypted) return true;
  } catch (e) {}
  return false;
}
function adminCookieFlags(req, cookiePath, maxAgeS){
  var f = "Path=" + cookiePath + "; HttpOnly; SameSite=Lax; Max-Age=" + maxAgeS;
  if (adminReqIsHttps(req)) f += "; Secure";
  return f;
}
function setAdminCookies(res, req, session){
  var access = ADMIN_ACCESS_COOKIE + "=" + encodeURIComponent(session.id) + "; " + adminCookieFlags(req, "/", Math.floor(ADMIN_ACCESS_MS / 1000));
  var refresh = ADMIN_REFRESH_COOKIE + "=" + encodeURIComponent(session.refresh) + "; " + adminCookieFlags(req, "/api/admin/refresh", ADMIN_REFRESH_MAX_AGE_S);
  try { res.setHeader("Set-Cookie", [access, refresh]); } catch (e) {}
}
function clearAdminCookies(res, req){
  var a = ADMIN_ACCESS_COOKIE + "=; " + adminCookieFlags(req, "/", 0);
  var r = ADMIN_REFRESH_COOKIE + "=; " + adminCookieFlags(req, "/api/admin/refresh", 0);
  try { res.setHeader("Set-Cookie", [a, r]); } catch (e) {}
}
function saveAdminSessionsThrottled(){
  var now = Date.now();
  if (now - lastAdminSessionsSave < 60000) return;
  lastAdminSessionsSave = now;
  saveAdminSessions();
}
function newAdminSession(email){
  var id = crypto.randomBytes(32).toString("hex");
  var refresh = crypto.randomBytes(48).toString("hex");
  var now = Date.now();
  adminSessions[id] = { email: email, createdAt: now, expiresAt: null, accessExpiresAt: now + ADMIN_ACCESS_MS, refreshHash: sha256Hex(refresh), prevRefreshHash: "", prevRotatedAt: 0, prevRefreshHashes: [], refreshCreatedAt: now, lastUsedAt: now }; // V103: prevRefreshHashes — aakhri 3 rotated refresh (theft history)
  saveAdminSessions();
  return { id: id, refresh: refresh };
}
function findAdminSessionByRefresh(refreshToken){
  var h = sha256Hex(refreshToken);
  if (!h) return null;
  var keys = Object.keys(adminSessions);
  for (var i = 0; i < keys.length; i++) {
    var s = adminSessions[keys[i]];
    if (!s) continue;
    if (s.refreshHash && s.refreshHash === h) return { id: keys[i], session: s, kind: "current" };
    if (s.prevRefreshHash && s.prevRefreshHash === h) return { id: keys[i], session: s, kind: "previous" };
    // V103: do rotation purana token bhi pehchanein — theft ho to session revoke ho (sirf 401 nahi)
    if (Array.isArray(s.prevRefreshHashes) && s.prevRefreshHashes.some(function (x) { return x && x.hash === h; })) return { id: keys[i], session: s, kind: "history" };
  }
  return null;
}
// V89: Admin login rate limiting — brute-force rokne ke liye (free, in-memory, koi paid service nahi).
// 5 ghalat koshishein (ek email + ek IP se) → 15 minute block (429). Kamyab login par counter clear.
// Note: counters memory mein hain — server restart (deploy/sleep) par clear ho jate hain; password
// phir bhi scrypt-hashed hai, is liye 5 guesses per 15 min per IP kaafi rok hai.
const ADMIN_LOGIN_MAX_ATTEMPTS = 5;
const ADMIN_LOGIN_BLOCK_MS = 15 * 60 * 1000;
const adminLoginAttempts = {}; // key (email + "|" + IP) -> { fails, blockedUntil }
function adminLoginKey(req, email) {
  var ip = "";
  try {
    var fwd = req && req.headers && req.headers["x-forwarded-for"];
    ip = (typeof fwd === "string" ? fwd.split(",")[0] : "").trim() || (req && req.socket && req.socket.remoteAddress) || "";
  } catch (e) {}
  return email + "|" + ip;
}
function adminLoginBlocked(req, email, res) {
  var rec = adminLoginAttempts[adminLoginKey(req, email)];
  if (rec && rec.blockedUntil && Date.now() < rec.blockedUntil) {
    var mins = Math.ceil((rec.blockedUntil - Date.now()) / 60000);
    sendJSON(res, 429, { ok: false, error: "Too many wrong attempts. Please try again in " + mins + " minute" + (mins === 1 ? "" : "s") + "." });
    return true;
  }
  return false;
}
function adminLoginFail(req, email) {
  var key = adminLoginKey(req, email);
  var rec = adminLoginAttempts[key] || { fails: 0, blockedUntil: 0 };
  rec.fails += 1;
  if (rec.fails >= ADMIN_LOGIN_MAX_ATTEMPTS) rec.blockedUntil = Date.now() + ADMIN_LOGIN_BLOCK_MS;
  adminLoginAttempts[key] = rec;
}
function adminLoginOk(req, email) { delete adminLoginAttempts[adminLoginKey(req, email)]; }
// V100: User login rate limiting — admin wala pattern (5 ghalat koshishein per email/username + IP → 15 min 429, kamyab login par clear).
// Sirf /api/login aur /api/auth/login par; OTP verify ke apne limits hain, wahan nahi.
const USER_LOGIN_MAX_ATTEMPTS = 5;
const USER_LOGIN_BLOCK_MS = 15 * 60 * 1000;
const userLoginAttempts = {}; // key (identifier + "|" + IP) -> { fails, blockedUntil }
function userLoginKey(req, identifier) {
  var ip = "";
  try {
    var fwd = req && req.headers && req.headers["x-forwarded-for"];
    ip = (typeof fwd === "string" ? fwd.split(",")[0] : "").trim() || (req && req.socket && req.socket.remoteAddress) || "";
  } catch (e) {}
  return String(identifier || "").toLowerCase() + "|" + ip;
}
function userLoginBlocked(req, identifier, res) {
  var rec = userLoginAttempts[userLoginKey(req, identifier)];
  if (rec && rec.blockedUntil && Date.now() < rec.blockedUntil) {
    var mins = Math.ceil((rec.blockedUntil - Date.now()) / 60000);
    sendJSON(res, 429, { ok: false, error: "Too many wrong attempts. Please try again in " + mins + " minute" + (mins === 1 ? "" : "s") + "." });
    return true;
  }
  return false;
}
function userLoginFail(req, identifier) {
  var key = userLoginKey(req, identifier);
  var rec = userLoginAttempts[key] || { fails: 0, blockedUntil: 0 };
  rec.fails += 1;
  if (rec.fails >= USER_LOGIN_MAX_ATTEMPTS) rec.blockedUntil = Date.now() + USER_LOGIN_BLOCK_MS;
  userLoginAttempts[key] = rec;
}
function userLoginOk(req, identifier) { delete userLoginAttempts[userLoginKey(req, identifier)]; }
function adminSessionStatus(token){
  if (!token || typeof token !== "string") return { status: "invalid", session: null };
  var s = adminSessions[token];
  if (!s) return { status: "invalid", session: null };
  if (!s.email) { delete adminSessions[token]; saveAdminSessions(); return { status: "invalid", session: null }; }
  if (s.expiresAt && Date.now() > s.expiresAt) { delete adminSessions[token]; saveAdminSessions(); return { status: "invalid", session: null }; } // V92: sirf purane expiry wale (agar koi reh gaya ho)
  if (s.accessExpiresAt && Date.now() > s.accessExpiresAt) return { status: "expired", session: s }; // V102: access 15 min idle ke baad expire — refresh se renew hota hai (logout NAHI)
  return { status: "ok", session: s };
}
function adminAuthFrom(req, data) { // V103: cookie-only — legacy header/body token hata diya (V102 transition khatam)
  try {
    var c = parseAdminCookies(req);
    if (c[ADMIN_ACCESS_COOKIE]) return { token: c[ADMIN_ACCESS_COOKIE], via: "cookie" };
  } catch (e) {}
  return { token: "", via: "" };
}
function adminCsrfOk(req) { // V102: cookie auth par CSRF — Origin match ya x-requested-with header (cross-site fetch preflight rokta hai)
  if (!req || req.method !== "POST") return true;
  var origin = (req.headers && req.headers.origin) || "";
  if (origin) {
    var host = (req.headers["x-forwarded-host"] || req.headers.host || "");
    var proto = String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() || ((req.socket && req.socket.encrypted) ? "https" : "http");
    return origin === proto + "://" + host;
  }
  return !!(req.headers && req.headers["x-requested-with"]);
}
function requireAdminToken(req, data, res) {
  var auth = adminAuthFrom(req, data);
  var st = adminSessionStatus(auth.token);
  if (st.status === "expired") { sendJSON(res, 401, { ok: false, error: "Admin session expired — please refresh.", code: "admin_access_expired" }); return null; }
  if (st.status !== "ok") { sendJSON(res, 401, { ok: false, error: "Admin login required. Please log in as the app owner." }); return null; }
  if (st.session.email !== OWNER_EMAIL) { sendJSON(res, 403, { ok: false, error: "Access denied. Only the app owner can access the Admin Panel." }); return null; } // V102: session email har request par OWNER_EMAIL se match — email badalne se Owner nahi banta
  if (auth.via === "cookie" && !adminCsrfOk(req)) { sendJSON(res, 403, { ok: false, error: "Request blocked — please reload the Admin Panel and try again." }); return null; }
  var now = Date.now();
  if (!st.session.lastUsedAt || now - st.session.lastUsedAt > 60000) { st.session.lastUsedAt = now; saveAdminSessionsThrottled(); }
  return st.session;
}
function handleAdminSetup(req, data, res) {
  const email = cleanEmail(data.email);
  const password = typeof data.password === "string" ? data.password : "";
  const confirm = typeof data.confirmPassword === "string" ? data.confirmPassword : "";
  if (adminLoginBlocked(req, email, res)) return; // V89: rate limit
  if (email !== OWNER_EMAIL) { adminLoginFail(req, email); return sendJSON(res, 403, { ok: false, error: "Only the pre-authorized owner email can set up the Admin Panel." }); }
  if (loadAdmin()) { return sendJSON(res, 400, { ok: false, error: "Admin account already exists — please log in." }); } // V100: already-exists par fail count NA karein — warna 5 setup koshishein owner ko 15 min lock kar deti hain
  if (password.length < 8) { adminLoginFail(req, email); return sendJSON(res, 400, { ok: false, error: "Admin password must be at least 8 characters." }); }
  if (password !== confirm) { adminLoginFail(req, email); return sendJSON(res, 400, { ok: false, error: "Passwords do not match." }); }
  const admin = { email: email, passHash: hashPassword(password), createdAt: new Date().toISOString() };
  if (!saveAdmin(admin)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  adminLoginOk(req, email);
  var sess = newAdminSession(email);
  setAdminCookies(res, req, sess); // V102: httpOnly cookies set karein
  sendJSON(res, 200, { ok: true }); // V103: token response se hata diya — cookies only
}
function handleAdminLogin(req, data, res) {
  const email = cleanEmail(data.email);
  const password = typeof data.password === "string" ? data.password : "";
  if (adminLoginBlocked(req, email, res)) return; // V89: rate limit
  if (email !== OWNER_EMAIL) { adminLoginFail(req, email); return sendJSON(res, 403, { ok: false, error: "Access denied. Only the app owner can log in here." }); }
  const admin = loadAdmin();
  if (!admin) { adminLoginFail(req, email); return sendJSON(res, 400, { ok: false, error: "Admin account is not set up yet. Please set up the admin password first." }); }
  if (!verifyPassword(password, admin.passHash)) { adminLoginFail(req, email); return sendJSON(res, 401, { ok: false, error: "Wrong password." }); } // V100: ghalat password = 401 (auth failure), 400 nahi
  adminLoginOk(req, email);
  var sess = newAdminSession(email);
  setAdminCookies(res, req, sess); // V102: httpOnly cookies set karein
  sendJSON(res, 200, { ok: true }); // V103: token response se hata diya — cookies only
}
function handleAdminLogout(req, data, res) { // V103: cookie-only — session delete + cookies clear
  var auth = adminAuthFrom(req, data);
  if (!auth.token || !adminSessions[auth.token]) { clearAdminCookies(res, req); return sendJSON(res, 401, { ok: false, error: "Admin login required." }); } // V100: bina token logout = 401
  delete adminSessions[auth.token]; saveAdminSessions();
  clearAdminCookies(res, req);
  sendJSON(res, 200, { ok: true });
}
// V102: refresh — access cookie renew (rotation ke saath). Refresh cookie Path=/api/admin/refresh
// par scoped hai, sirf yahan bheja jata hai. Purana refresh 60s grace mein dobara aaye to
// normal rotation (do tabs ek saath refresh karein to bhi kaam kare); grace ke baad purana
// refresh = theft → session revoke.
function handleAdminRefresh(req, res) {
  if (!adminCsrfOk(req)) return sendJSON(res, 403, { ok: false, error: "Request blocked — please reload the Admin Panel and try again." });
  var c = parseAdminCookies(req);
  var rt = c[ADMIN_REFRESH_COOKIE] || "";
  if (!rt) { clearAdminCookies(res, req); return sendJSON(res, 401, { ok: false, error: "Admin login required. Please log in as the app owner." }); }
  var found = findAdminSessionByRefresh(rt);
  if (!found) { clearAdminCookies(res, req); return sendJSON(res, 401, { ok: false, error: "Admin login required. Please log in as the app owner." }); }
  var s = found.session;
  if (found.kind === "history") { // V103: do rotation purana refresh = theft — session revoke
    delete adminSessions[found.id]; saveAdminSessions();
    clearAdminCookies(res, req);
    return sendJSON(res, 401, { ok: false, error: "Admin session revoked. Please log in again." });
  }
  if (found.kind === "previous" && Date.now() - (s.prevRotatedAt || 0) > ADMIN_REFRESH_GRACE_MS) {
    delete adminSessions[found.id]; saveAdminSessions(); // V102: rotated refresh dobara use = theft — session revoke
    clearAdminCookies(res, req);
    return sendJSON(res, 401, { ok: false, error: "Admin session revoked. Please log in again." });
  }
  var now = Date.now();
  var newRefresh = crypto.randomBytes(48).toString("hex");
  // V103: purana current hash history mein daalein (aakhri 3) — phir naya current banayein
  if (s.refreshHash) {
    if (!Array.isArray(s.prevRefreshHashes)) s.prevRefreshHashes = [];
    s.prevRefreshHashes.push({ hash: s.refreshHash, rotatedAt: now });
    if (s.prevRefreshHashes.length > 3) s.prevRefreshHashes.splice(0, s.prevRefreshHashes.length - 3);
  }
  s.prevRefreshHash = s.refreshHash || "";
  s.prevRotatedAt = now;
  s.refreshHash = sha256Hex(newRefresh);
  s.refreshCreatedAt = now;
  s.accessExpiresAt = now + ADMIN_ACCESS_MS;
  s.lastUsedAt = now;
  saveAdminSessions();
  setAdminCookies(res, req, { id: found.id, refresh: newRefresh });
  sendJSON(res, 200, { ok: true, email: s.email });
}
// V102: migrate — V103 mein HATA DIYA (legacy localStorage token se cookies banana band).
// V102: revoke-all — Owner ke saare admin sessions khatam (account compromise par).
function handleAdminRevokeAll(req, data, res) {
  var s = requireAdminToken(req, data, res);
  if (!s) return;
  var n = 0;
  Object.keys(adminSessions).forEach(function(k){ if (adminSessions[k] && adminSessions[k].email === OWNER_EMAIL) { delete adminSessions[k]; n++; } });
  saveAdminSessions();
  clearAdminCookies(res, req);
  sendJSON(res, 200, { ok: true, revoked: n });
}
// V88: admin token verify — panel khulne se pehle client token check karta hai (bina data bheje).
// Token ghalat/expired ho to 401 — panel kabhi nahi khulta.
function handleAdminVerify(req, res) {
  const s = requireAdminToken(req, null, res);
  if (!s) return;
  sendJSON(res, 200, { ok: true, email: s.email });
}
function handleAdminResetUserPassword(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const target = cleanName(data.target);
  const newPassword = typeof data.newPassword === "string" ? data.newPassword : "";
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (newPassword.length < 6) return sendJSON(res, 400, { ok: false, error: "New password must be at least 6 characters." });
  const users = loadUsers();
  const key = findUserByEmailOrName(users, target);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name or email." });
  if (key.toLowerCase() === APP_OWNER) return sendJSON(res, 400, { ok: false, error: "The app owner's password cannot be reset from here." });
  users[key].pass = hashPassword(newPassword);
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  sendJSON(res, 200, { ok: true });
}

// V79: Admin Panel — kisi bhi user ke wallet mein coins add karein (sirf owner).
// Owner apne account mein bhi add kar sakta hai (ban/reset ki tarah band nahi).
function handleAdminAddCoins(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return; // V76-new: sirf owner ka admin token
  const target = cleanName(data.target);
  const amount = Number(data.amount); // V100: pehle raw value check karein — Math.floor(10.5) = 10 chhupata tha
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  const idemKey = typeof data.idempotencyKey === "string" ? data.idempotencyKey.trim().slice(0, 80) : "";
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!Number.isFinite(amount) || !Number.isInteger(amount) || amount < 1 || amount > 10000000) return sendJSON(res, 400, { ok: false, error: "Amount must be a whole number between 1 and 10,000,000 coins." }); // V100: 10.5 jaisi fractional amount band
  const users = loadUsers();
  const key = findUserByEmailOrName(users, target);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name or email." });
  // V94: idempotency — wahi key dobara aaye to dobara apply NA karein, pehla result wapas dein.
  if (idemKey) {
    const dup = txCache.find(function(t){ return t && t.key === idemKey && t.type === "admin_grant" && t.user && t.user.toLowerCase() === key.toLowerCase(); });
    if (dup) { normalizeUser(users[key], users); return sendJSON(res, 200, { ok: true, coins: users[key].coins, prevBalance: dup.prevBalance, newBalance: dup.newBalance, deduped: true }); }
  }
  normalizeUser(users[key], users);
  const prevCoins = (typeof users[key].coins === "number" ? users[key].coins : 0);
  users[key].coins = prevCoins + amount;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
  try { logTx(key, "admin_grant", amount, "Admin added " + amount + " coins" + (reason ? " — " + reason : ""), { prevBalance: prevCoins, newBalance: users[key].coins, key: idemKey }); } catch (e) {}
  logModeration("coins_add", session.email, key, "user", reason, { amount: amount, prevBalance: prevCoins, newBalance: users[key].coins });
  sendJSON(res, 200, { ok: true, coins: users[key].coins, prevBalance: prevCoins, newBalance: users[key].coins });
}
// V94: Admin Deduct Coins — balance se zyada kabhi nahi kat-ta (negative balance nahi), reason lazmi.
function handleAdminDeductCoins(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const target = cleanName(data.target);
  const amount = Number(data.amount); // V100: pehle raw value check karein — Math.floor(10.5) = 10 chhupata tha
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  const idemKey = typeof data.idempotencyKey === "string" ? data.idempotencyKey.trim().slice(0, 80) : "";
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!reason) return sendJSON(res, 400, { ok: false, error: "Please enter a reason for deducting coins." });
  if (!Number.isFinite(amount) || !Number.isInteger(amount) || amount < 1 || amount > 10000000) return sendJSON(res, 400, { ok: false, error: "Amount must be a whole number between 1 and 10,000,000 coins." }); // V100: 10.5 jaisi fractional amount band
  const users = loadUsers();
  const key = findUserByEmailOrName(users, target);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name or email." });
  if (idemKey) {
    const dup = txCache.find(function(t){ return t && t.key === idemKey && t.type === "admin_deduct" && t.user && t.user.toLowerCase() === key.toLowerCase(); });
    if (dup) { normalizeUser(users[key], users); return sendJSON(res, 200, { ok: true, coins: users[key].coins, prevBalance: dup.prevBalance, newBalance: dup.newBalance, deduped: true }); }
  }
  normalizeUser(users[key], users);
  const prevCoins = (typeof users[key].coins === "number" ? users[key].coins : 0);
  if (amount > prevCoins) return sendJSON(res, 400, { ok: false, error: "Insufficient balance — user has only " + prevCoins + " coins.", coins: prevCoins });
  users[key].coins = prevCoins - amount;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
  try { logTx(key, "admin_deduct", -amount, "Admin deducted " + amount + " coins — " + reason, { prevBalance: prevCoins, newBalance: users[key].coins, key: idemKey }); } catch (e) {}
  logModeration("coins_deduct", session.email, key, "user", reason, { amount: amount, prevBalance: prevCoins, newBalance: users[key].coins });
  sendJSON(res, 200, { ok: true, coins: users[key].coins, prevBalance: prevCoins, newBalance: users[key].coins });
}

// ===== V94: Coins, Wallet, Gifts, VIP & Levels Management — admin endpoints =====
// Atomicity note: Node single-threaded hai — har handler load-mutate-save synchronous karta hai,
// is liye ek request ke andar balance update + tx record atomic hai (koi alag lock system nahi).
function handleAdminWallet(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const search = (params.get("q") || "").trim().toLowerCase();
  let page = parseInt(params.get("page") || "1", 10); if (!Number.isFinite(page) || page < 1) page = 1;
  const users = loadUsers();
  const all = Object.values(users);
  const totalCoins = all.reduce(function(s, u){ return s + ((u && typeof u.coins === "number") ? u.coins : 0); }, 0);
  const totalBeans = all.reduce(function(s, u){ return s + ((u && typeof u.beans === "number") ? u.beans : 0); }, 0);
  let totalAdded = 0, totalDeducted = 0;
  txCache.forEach(function(t){
    if (!t || typeof t.amount !== "number") return;
    if (t.amount > 0 && (t.type === "admin_grant" || t.type === "daily_reward" || t.type === "claim" || t.type === "referral")) totalAdded += t.amount;
    if (t.amount < 0 && (t.type === "admin_deduct" || t.type === "boost")) totalDeducted += Math.abs(t.amount);
  });
  const giftsValue = (giftLogCache || []).reduce(function(s, g){ return s + ((g && typeof g.cost === "number") ? g.cost : 0); }, 0);
  let list = Object.keys(users).map(function(k){
    const u = users[k];
    normalizeUser(u, users);
    return { name: k, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : k, id: u.id, avatar: u.avatar || "", coins: u.coins || 0, beans: u.beans || 0, level: levelFor(u.xp || 0), vip: vipStatus(u).status };
  });
  if (search) list = list.filter(function(x){ return x.name.toLowerCase().indexOf(search) !== -1 || x.displayName.toLowerCase().indexOf(search) !== -1 || String(x.id).toLowerCase().indexOf(search) !== -1; });
  list.sort(function(a, b){ return (b.coins || 0) - (a.coins || 0); });
  const total = list.length, pages = Math.max(1, Math.ceil(total / 50));
  if (page > pages) page = pages;
  sendJSON(res, 200, { ok: true, stats: { totalCoins: totalCoins, totalBeans: totalBeans, totalAdded: totalAdded, totalDeducted: totalDeducted, giftsValue: giftsValue, totalUsers: all.length }, wallets: list.slice((page - 1) * 50, page * 50), total: total, page: page, pages: pages });
}
function handleAdminTransactions(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const type = (params.get("type") || "all").trim();
  const search = (params.get("q") || "").trim().toLowerCase();
  const txid = (params.get("txid") || "").trim();
  const from = (params.get("from") || "").trim();
  const to = (params.get("to") || "").trim();
  let limit = parseInt(params.get("limit") || "50", 10); if (!Number.isFinite(limit) || limit < 1) limit = 50; if (limit > 200) limit = 200;
  let offset = parseInt(params.get("offset") || "0", 10); if (!Number.isFinite(offset) || offset < 0) offset = 0;
  const users = loadUsers();
  const idMap = {};
  Object.keys(users).forEach(function(k){ idMap[k.toLowerCase()] = users[k].id; });
  let list = txCache.slice().reverse();
  if (type && type !== "all") list = list.filter(function(t){ return t && t.type === type; });
  if (search) list = list.filter(function(t){ return t && t.user && (t.user.toLowerCase().indexOf(search) !== -1 || String(idMap[t.user.toLowerCase()] || "").toLowerCase().indexOf(search) !== -1); });
  if (txid) list = list.filter(function(t){ return t && t.id && t.id.toLowerCase().indexOf(txid.toLowerCase()) !== -1; });
  if (from) { const f = new Date(from + "T00:00:00Z").getTime(); if (Number.isFinite(f)) list = list.filter(function(t){ return t && (t.time || 0) >= f; }); }
  if (to) { const tt = new Date(to + "T23:59:59Z").getTime(); if (Number.isFinite(tt)) list = list.filter(function(t){ return t && (t.time || 0) <= tt; }); }
  const total = list.length;
  const page = list.slice(offset, offset + limit).map(function(t){
    return { id: t.id || "", user: t.user || "", userId: idMap[(t.user || "").toLowerCase()] || "", type: t.type || "", amount: t.amount || 0, prevBalance: (t.prevBalance === undefined ? null : t.prevBalance), newBalance: (t.newBalance === undefined ? null : t.newBalance), prevBeans: (t.prevBeans === undefined ? null : t.prevBeans), newBeans: (t.newBeans === undefined ? null : t.newBeans), status: t.status || "completed", text: t.text || "", time: t.time || 0 }; // V100: prevBeans/newBeans bhi wapas dein
  });
  sendJSON(res, 200, { ok: true, transactions: page, total: total });
}
function handleAdminTxAnalytics(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  function bucket(t){
    if (!t || typeof t.amount !== "number") return null;
    if (t.amount > 0 && (t.type === "admin_grant" || t.type === "daily_reward" || t.type === "claim" || t.type === "referral")) return "added";
    if (t.amount < 0 && t.type === "gift_sent") return "gifts";
    if (t.amount < 0 && (t.type === "admin_deduct" || t.type === "boost")) return "deducted";
    return null;
  }
  const now = new Date();
  const dayMs = 24 * 3600 * 1000;
  function dayStart(d){ const x = new Date(d); x.setUTCHours(0, 0, 0, 0); return x.getTime(); }
  const daily = [];
  for (let i = 29; i >= 0; i--) {
    const d0 = dayStart(now.getTime() - i * dayMs);
    const b = { date: new Date(d0).toISOString().slice(0, 10), added: 0, deducted: 0, gifts: 0 };
    txCache.forEach(function(t){ if (!t || (t.time || 0) < d0 || (t.time || 0) >= d0 + dayMs) return; const k = bucket(t); if (k) b[k] += Math.abs(t.amount); });
    daily.push(b);
  }
  const weekly = [];
  const dow = (now.getUTCDay() + 6) % 7; // Monday = 0
  const thisMon = dayStart(now.getTime() - dow * dayMs);
  for (let i = 11; i >= 0; i--) {
    const w0 = thisMon - i * 7 * dayMs;
    const b = { week: new Date(w0).toISOString().slice(0, 10), added: 0, deducted: 0, gifts: 0 };
    txCache.forEach(function(t){ if (!t || (t.time || 0) < w0 || (t.time || 0) >= w0 + 7 * dayMs) return; const k = bucket(t); if (k) b[k] += Math.abs(t.amount); });
    weekly.push(b);
  }
  const monthly = [];
  for (let i = 11; i >= 0; i--) {
    const m = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth() - i, 1));
    const m0 = m.getTime();
    const m1 = new Date(Date.UTC(m.getUTCFullYear(), m.getUTCMonth() + 1, 1)).getTime();
    const b = { month: m.toISOString().slice(0, 7), added: 0, deducted: 0, gifts: 0 };
    txCache.forEach(function(t){ if (!t || (t.time || 0) < m0 || (t.time || 0) >= m1) return; const k = bucket(t); if (k) b[k] += Math.abs(t.amount); });
    monthly.push(b);
  }
  function sumRange(arr){ const s = { added: 0, deducted: 0, gifts: 0 }; arr.forEach(function(b){ s.added += b.added; s.deducted += b.deducted; s.gifts += b.gifts; }); return s; }
  sendJSON(res, 200, { ok: true, daily: daily, weekly: weekly, monthly: monthly, today: daily[daily.length - 1], thisWeek: sumRange(weekly.slice(-1)), thisMonth: monthly[monthly.length - 1] });
}
// V94: Public gift catalog — live room gift tray is se load hota hai (enabled gifts only).
function handleGetGifts(req, res) {
  const gifts = giftCatalogCache.filter(function(g){ return g && g.enabled; }).map(function(g){ return { id: g.id, name: g.name, price: g.price, icon: g.icon || "🎁", image: g.image || "" }; });
  sendJSON(res, 200, { ok: true, gifts: gifts });
}
function handleAdminGifts(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const sent = {};
  (giftLogCache || []).forEach(function(g){ if (!g || !g.gift) return; const k = String(g.gift).toLowerCase(); sent[k] = (sent[k] || 0) + 1; });
  const gifts = giftCatalogCache.map(function(g){ return { id: g.id, name: g.name, price: g.price, enabled: !!g.enabled, icon: g.icon || "🎁", image: g.image || "", sent: sent[String(g.id).toLowerCase()] || 0 }; });
  const totalSent = (giftLogCache || []).length;
  sendJSON(res, 200, { ok: true, gifts: gifts, totalSent: totalSent });
}
function handleAdminGift(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const id = typeof data.id === "string" ? data.id.trim().toLowerCase() : "";
  const name = typeof data.name === "string" ? data.name.trim().slice(0, 30) : "";
  const price = Math.floor(Number(data.price));
  const enabled = data.enabled !== false;
  const icon = typeof data.icon === "string" ? data.icon.trim().slice(0, 8) : "🎁";
  const image = typeof data.image === "string" ? data.image.trim() : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a gift name." });
  if (!Number.isFinite(price) || price < 1 || price > 1000000) return sendJSON(res, 400, { ok: false, error: "Price must be between 1 and 1,000,000 coins." });
  if (image && (!image.startsWith("data:image/") || image.length > 200000)) return sendJSON(res, 400, { ok: false, error: "Gift image must be an image under 200KB." });
  const existing = id ? catalogGift(id) : null;
  if (existing) {
    existing.name = name; existing.price = price; existing.enabled = enabled; existing.icon = icon || existing.icon; existing.image = image;
    if (!saveGiftCatalog(giftCatalogCache)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
    logModeration("gift_update", session.email, id, "gift", "", { name: name, price: price, enabled: enabled });
    return sendJSON(res, 200, { ok: true, gift: existing });
  }
  if (!id || !/^[a-z0-9][a-z0-9-]{1,19}$/.test(id)) return sendJSON(res, 400, { ok: false, error: "Gift ID must be 2–20 lowercase letters, numbers or dashes." });
  const gift = { id: id, name: name, price: price, enabled: enabled, icon: icon || "🎁", image: image };
  giftCatalogCache.push(gift);
  if (!saveGiftCatalog(giftCatalogCache)) { giftCatalogCache.pop(); return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." }); }
  logModeration("gift_create", session.email, id, "gift", "", { name: name, price: price, enabled: enabled });
  sendJSON(res, 200, { ok: true, gift: gift });
}
function handleAdminGiftHistory(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const search = (params.get("q") || "").trim().toLowerCase();
  let limit = parseInt(params.get("limit") || "50", 10); if (!Number.isFinite(limit) || limit < 1) limit = 50; if (limit > 200) limit = 200;
  let offset = parseInt(params.get("offset") || "0", 10); if (!Number.isFinite(offset) || offset < 0) offset = 0;
  let list = (giftLogCache || []).slice().reverse();
  if (search) list = list.filter(function(g){ return g && ((g.from || "").toLowerCase().indexOf(search) !== -1 || (g.to || "").toLowerCase().indexOf(search) !== -1 || (g.gift || "").toLowerCase().indexOf(search) !== -1); });
  const total = list.length;
  const page = list.slice(offset, offset + limit).map(function(g){
    const cat = catalogGift(g.gift || "");
    return { from: g.from || "", to: g.to || "", gift: g.gift || "", giftName: cat ? cat.name : (g.gift || ""), cost: g.cost || 0, time: g.time || 0 };
  });
  sendJSON(res, 200, { ok: true, history: page, total: total });
}
function handleAdminVipPlans(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  sendJSON(res, 200, { ok: true, plans: vipPlansCache });
}
function handleAdminVipPlan(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const id = typeof data.id === "string" ? data.id.trim().toLowerCase() : "";
  const name = typeof data.name === "string" ? data.name.trim().slice(0, 40) : "";
  const priceCoins = Math.floor(Number(data.priceCoins));
  const durationDays = Math.floor(Number(data.durationDays));
  const badge = typeof data.badge === "string" ? data.badge.trim().slice(0, 12) : "VIP";
  const enabled = data.enabled !== false;
  let benefits = [];
  if (Array.isArray(data.benefits)) benefits = data.benefits.filter(function(b){ return typeof b === "string" && b.trim(); }).slice(0, 10).map(function(b){ return b.trim().slice(0, 60); });
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a plan name." });
  if (!Number.isFinite(priceCoins) || priceCoins < 0 || priceCoins > 10000000) return sendJSON(res, 400, { ok: false, error: "Price must be between 0 and 10,000,000 coins." });
  if (!Number.isFinite(durationDays) || durationDays < 1 || durationDays > 365) return sendJSON(res, 400, { ok: false, error: "Duration must be between 1 and 365 days." });
  const existing = id ? vipPlansCache.find(function(p){ return p && String(p.id).toLowerCase() === id; }) : null;
  if (existing) {
    existing.name = name; existing.priceCoins = priceCoins; existing.durationDays = durationDays; existing.benefits = benefits; existing.badge = badge || existing.badge; existing.enabled = enabled;
    if (!saveVipPlans(vipPlansCache)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
    logModeration("vip_plan_update", session.email, id, "vip_plan", "", { name: name, priceCoins: priceCoins, durationDays: durationDays });
    return sendJSON(res, 200, { ok: true, plan: existing });
  }
  if (!id || !/^[a-z0-9][a-z0-9-]{1,19}$/.test(id)) return sendJSON(res, 400, { ok: false, error: "Plan ID must be 2–20 lowercase letters, numbers or dashes." });
  const plan = { id: id, name: name, priceCoins: priceCoins, durationDays: durationDays, benefits: benefits, badge: badge || "VIP", enabled: enabled };
  vipPlansCache.push(plan);
  if (!saveVipPlans(vipPlansCache)) { vipPlansCache.pop(); return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." }); }
  logModeration("vip_plan_create", session.email, id, "vip_plan", "", { name: name, priceCoins: priceCoins, durationDays: durationDays });
  sendJSON(res, 200, { ok: true, plan: plan });
}
function handleAdminVipUsers(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const search = (params.get("q") || "").trim().toLowerCase();
  const users = loadUsers();
  let list = Object.keys(users).map(function(k){
    const u = users[k];
    normalizeUser(u, users);
    const vs = vipStatus(u);
    return { name: k, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : k, id: u.id, avatar: u.avatar || "", level: levelFor(u.xp || 0), vip: vs.status, planId: vs.planId, planName: vs.planName, since: vs.since, expiresAt: vs.expiresAt, grantedBy: (u.vip && u.vip.grantedBy) || "" };
  });
  if (search) list = list.filter(function(x){ return x.name.toLowerCase().indexOf(search) !== -1 || x.displayName.toLowerCase().indexOf(search) !== -1 || String(x.id).toLowerCase().indexOf(search) !== -1; });
  const counts = { active: list.filter(function(x){ return x.vip === "active"; }).length, expired: list.filter(function(x){ return x.vip === "expired"; }).length, total: list.length };
  list.sort(function(a, b){ return (a.vip === "active" ? 0 : 1) - (b.vip === "active" ? 0 : 1); });
  sendJSON(res, 200, { ok: true, users: list.slice(0, 200), counts: counts });
}
function handleAdminVipGrant(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  if (!featureOn("vip")) return sendJSON(res, 503, { ok: false, error: "VIP is turned off by the admin — no new VIP grants.", featureOff: "vip" }); // V97
  const target = cleanName(data.target);
  const planId = typeof data.planId === "string" ? data.planId.trim().toLowerCase() : "";
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!reason) return sendJSON(res, 400, { ok: false, error: "Please enter a reason for granting VIP." });
  if (!planId) return sendJSON(res, 400, { ok: false, error: "Please choose a VIP plan." });
  const plan = vipPlansCache.find(function(p){ return p && String(p.id).toLowerCase() === planId; });
  if (!plan) return sendJSON(res, 400, { ok: false, error: "VIP plan not found." });
  if (!plan.enabled) return sendJSON(res, 400, { ok: false, error: "This VIP plan is disabled." });
  if (plan.proposed && !VIP_ACTIVATION_ENABLED) return sendJSON(res, 403, { ok: false, error: "This VIP/SVIP tier is not activated yet — Owner approval is required first." }); // V127: naye tiers GATED OFF
  const users = loadUsers();
  const key = findUserByEmailOrName(users, target);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name or email." });
  normalizeUser(users[key], users);
  const now = Date.now();
  users[key].vip = { planId: plan.id, planName: plan.name, since: new Date(now).toISOString(), expiresAt: new Date(now + plan.durationDays * 24 * 3600 * 1000).toISOString(), grantedBy: session.email };
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
  logModeration("vip_grant", session.email, key, "user", reason, { planId: plan.id, planName: plan.name, durationDays: plan.durationDays, expiresAt: users[key].vip.expiresAt });
  sendJSON(res, 200, { ok: true, vip: users[key].vip });
}
function handleAdminVipRevoke(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const target = cleanName(data.target);
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!reason) return sendJSON(res, 400, { ok: false, error: "Please enter a reason for revoking VIP." });
  const users = loadUsers();
  const key = findUserByEmailOrName(users, target);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name or email." });
  normalizeUser(users[key], users);
  const prev = users[key].vip;
  if (!prev || typeof prev !== "object") return sendJSON(res, 400, { ok: false, error: "This user has no VIP membership." });
  users[key].vip = null;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
  logModeration("vip_revoke", session.email, key, "user", reason, { planId: prev.planId || "", planName: prev.planName || "" });
  sendJSON(res, 200, { ok: true });
}
function handleAdminLevels(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const users = loadUsers();
  const buckets = { "1-5": 0, "6-10": 0, "11-20": 0, "21-50": 0, "51+": 0 };
  let totalXp = 0;
  const rows = Object.keys(users).map(function(k){
    const u = users[k];
    normalizeUser(u, users);
    const xp = u.xp || 0;
    const level = levelFor(xp);
    totalXp += xp;
    if (level <= 5) buckets["1-5"]++;
    else if (level <= 10) buckets["6-10"]++;
    else if (level <= 20) buckets["11-20"]++;
    else if (level <= 50) buckets["21-50"]++;
    else buckets["51+"]++;
    return { name: k, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : k, id: u.id, avatar: u.avatar || "", level: level, xp: xp, xpIntoLevel: xp % 100, xpToNext: level >= 100 ? 0 : 100 - (xp % 100) };
  });
  rows.sort(function(a, b){ return (b.xp || 0) - (a.xp || 0); });
  const requirements = [1, 2, 3, 5, 10, 20, 50, 100].map(function(l){ return { level: l, xpRequired: (l - 1) * 100 }; });
  sendJSON(res, 200, { ok: true, buckets: buckets, requirements: requirements, top: rows.slice(0, 10), totalUsers: rows.length, totalXp: totalXp, xpPerLevel: 100, maxLevel: 100 });
}
function handleAdminRewards(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  // V94: ye 6 tasks computeDailyTasks ke defs se milte hain (id/name/reward wahi) — test se verify hota hai.
  const tasks = [
    { id: "daily_coins", name: "Daily Free Coins", desc: "Claim your 500 free coins for today", need: 1, reward: DAILY_COINS, daily: true },
    { id: "first_live", name: "Go Live Today", desc: "Host a live stream today", need: 1, reward: 100, daily: true },
    { id: "send_gifts", name: "Send 3 Gifts", desc: "Send 3 gifts to any host today", need: 3, reward: 50, daily: true },
    { id: "get_likes", name: "Get 10 Likes", desc: "Receive 10 likes on your lives in total", need: 10, reward: 100, daily: false },
    { id: "get_fans", name: "Get 10 Fans", desc: "Reach 10 followers in total", need: 10, reward: 50, daily: false },
    { id: "host_10", name: "Host 10 Lives", desc: "Host 10 live streams in total", need: 10, reward: 200, daily: false }
  ];
  const claims = loadDaily();
  const today = todayStr();
  const perTask = {};
  tasks.forEach(function(t){ perTask[t.id] = { today: 0, total: 0 }; });
  let claimsToday = 0;
  const recent = [];
  Object.keys(claims).forEach(function(k){
    const parts = String(k).split("|");
    if (parts.length < 3) return;
    const taskId = parts[1];
    const when = parts[2];
    if (perTask[taskId]) perTask[taskId].total++;
    if (when === today) { claimsToday++; if (perTask[taskId]) perTask[taskId].today++; }
    recent.push({ user: parts[0], taskId: taskId, date: when, time: claims[k] || 0 });
  });
  recent.sort(function(a, b){ return (b.time || 0) - (a.time || 0); });
  let totalPaid = 0;
  txCache.forEach(function(t){ if (t && t.type === "daily_reward" && typeof t.amount === "number" && t.amount > 0) totalPaid += t.amount; });
  sendJSON(res, 200, { ok: true, tasks: tasks, claimsToday: claimsToday, perTask: perTask, totalPaid: totalPaid, recent: recent.slice(0, 20) });
}

// ===== v77: Admin Panel — sirf app admin (owner + promoted admins). Har endpoint pehle admin check karta hai. =====
function handleAdminStats(req, res) {
  if (!requireAdminToken(req, null, res)) return; // V76-new: sirf owner ka admin token
  const reports = loadReports();
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry
  const all = Object.values(users);
  const banned = all.filter((u) => u && u.banned).length;
  const admins = Object.keys(users).filter((k) => k.toLowerCase() === APP_OWNER).length; // v77: sirf owner admin hai
  const liveNow = Object.keys(liveRooms || {}).length;
  const totalCoins = all.reduce((s, u) => s + (u && typeof u.coins === "number" ? u.coins : 0), 0);
  sendJSON(res, 200, { ok: true, totalUsers: all.length, liveNow: liveNow, totalReports: reports.length, banned: banned, admins: admins, totalCoins: totalCoins, totalGifts: (giftLogCache || []).length });
}

function handleAdminUsers(req, res) {
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const search = (params.get("q") || "").trim().toLowerCase();
  if (!requireAdminToken(req, null, res)) return; // V76-new: sirf owner ka admin token
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry
  let list = Object.keys(users).map(function(k){
    const u = users[k];
    normalizeUser(u, users);
    return { name: k, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : k, id: u.id, level: levelFor(u.xp || 0), coins: u.coins || 0, beans: u.beans || 0, followers: (u.followers || []).length, following: (u.following || []).length, created: u.created || "", banned: !!u.banned, isAdmin: k.toLowerCase() === APP_OWNER, avatar: u.avatar || "" };
  });
  if (search) list = list.filter(function(x){ return x.name.toLowerCase().indexOf(search) !== -1 || x.displayName.toLowerCase().indexOf(search) !== -1 || String(x.id).toLowerCase().indexOf(search) !== -1; });
  list.sort(function(a, b){ return (a.created < b.created) ? 1 : -1; });
  sendJSON(res, 200, { ok: true, users: list.slice(0, 200) });
}

// V95: Admin Panel — ek user ki poori detail (View button). Sirf owner ka admin token.
// Root cause fix ka backend hissa: pehle View live-room profile popup kholta tha (public
// /api/profile — email/coins/VIP/ban history chhupata hai, aur z-index 60 popup z-index 300
// panel ke peeche khulta tha). Ye endpoint asal database se poora admin-safe record deta hai.
function handleAdminUser(req, res) {
  if (!requireAdminToken(req, null, res)) return; // V76-new: sirf owner ka admin token
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const name = (params.get("name") || "").trim();
  const id = (params.get("id") || "").trim();
  if (!name && !id) return sendJSON(res, 400, { ok: false, error: "Please enter a user name or ID." });
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry (pehle check karein)
  let key = null;
  if (name) key = findUserKey(users, name);
  if (!key && id) key = Object.keys(users).find(function(k){ return users[k] && String(users[k].id) === id; }) || null;
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name or ID." });
  normalizeUser(users[key], users);
  const u = users[key];
  const xp = u.xp || 0;
  const level = levelFor(xp);
  const vip = vipStatus(u);
  // Online: is waqt koi socket is naam se connected hai ya nahi (asal socket data).
  let online = false;
  try { for (const [, s] of io.sockets.sockets) { if (s && s.data && s.data.userName && String(s.data.userName).toLowerCase() === key.toLowerCase()) { online = true; break; } } } catch (e) {}
  const giftHistory = (giftLogCache || []).filter(function(g){ return g && ((g.from && g.from.toLowerCase() === key.toLowerCase()) || (g.to && g.to.toLowerCase() === key.toLowerCase())); }).slice().reverse().slice(0, 50).map(function(g){ return { from: g.from || "", to: g.to || "", gift: g.gift || "", cost: (typeof g.cost === "number" ? g.cost : null), time: g.time || 0 }; });
  const transactions = loadTx().filter(function(t){ return t && t.user && String(t.user).toLowerCase() === key.toLowerCase(); }).slice().reverse().slice(0, 50).map(function(t){ return { id: t.id || "", type: t.type || "", amount: (typeof t.amount === "number" ? t.amount : null), prevBalance: (typeof t.prevBalance === "number" ? t.prevBalance : null), newBalance: (typeof t.newBalance === "number" ? t.newBalance : null), text: t.text || "", time: t.time || 0 }; });
  const moderationHistory = loadModeration().filter(function(m){ return m && m.target && String(m.target).toLowerCase() === key.toLowerCase(); }).slice().reverse().slice(0, 50);
  // NOTE: pass / passHash kabhi response mein nahi aate — user record se sirf neeche wale fields bheje jate hain.
  sendJSON(res, 200, { ok: true, user: {
    name: key, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : key, id: u.id,
    avatar: u.avatar || "", cover: u.cover || "", bio: u.bio || "",
    email: (u.email && String(u.email).trim()) ? u.email : null, authProvider: u.authProvider || "",
    created: u.created || "", isOwner: key.toLowerCase() === APP_OWNER,
    banned: !!u.banned, banReason: u.banReason || "", bannedBy: u.bannedBy || "", bannedAt: u.bannedAt || "", banExpiresAt: (u.banExpiresAt === null ? null : (u.banExpiresAt || "")),
    online: online, lastSeen: (typeof u.lastSeen === "number" ? u.lastSeen : 0),
    level: level, xp: xp, xpToNext: (level >= 100 ? 0 : 100 - (xp % 100)),
    livesHosted: u.livesHosted || 0, likesReceived: u.likesReceived || 0, giftsReceived: u.giftsReceived || 0,
    coins: (typeof u.coins === "number" ? u.coins : 0), beans: (typeof u.beans === "number" ? u.beans : 0),
    followers: Array.isArray(u.followers) ? u.followers.slice(0, 200) : [], following: Array.isArray(u.following) ? u.following.slice(0, 200) : [],
    vip: { status: vip.status, planId: vip.planId, planName: vip.planName, since: vip.since, expiresAt: vip.expiresAt, grantedBy: (u.vip && u.vip.grantedBy) ? u.vip.grantedBy : "" },
    giftHistory: giftHistory, transactions: transactions, moderationHistory: moderationHistory
  }});
}

function handleAdminReports(req, res) {
  if (!requireAdminToken(req, null, res)) return; // V76-new: sirf owner ka admin token
  const users = loadUsers();
  const reports = loadReports().slice().reverse().slice(0, 100);
  sendJSON(res, 200, { ok: true, reports: reports });
}

function handleAdminBan(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return; // V76-new: sirf owner ka admin token
  const target = cleanName(data.target);
  const banned = data.banned === true;
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  let dur = 0; // V93: durationHours > 0 = temp ban, 0/missing = permanent (purana shape)
  if (data.durationHours !== undefined && data.durationHours !== null && data.durationHours !== "") {
    dur = Number(data.durationHours);
    if (!Number.isFinite(dur) || dur < 0) return sendJSON(res, 400, { ok: false, error: "Duration must be a number of hours (0 = permanent)." });
  }
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, target);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  if (key.toLowerCase() === APP_OWNER) return sendJSON(res, 400, { ok: false, error: "The app owner cannot be banned." });
  normalizeUser(users[key], users);
  if (banned) {
    const temp = dur > 0;
    users[key].banned = true;
    users[key].banReason = reason;
    users[key].bannedBy = session.email;
    users[key].bannedAt = new Date().toISOString();
    users[key].banExpiresAt = temp ? new Date(Date.now() + dur * 3600 * 1000).toISOString() : null;
    if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
    logModeration(temp ? "ban_temp" : "ban_perm", session.email, key, "user", reason, { durationHours: temp ? dur : 0, banExpiresAt: users[key].banExpiresAt });
    sendJSON(res, 200, { ok: true, banned: true, banExpiresAt: users[key].banExpiresAt });
  } else {
    users[key].banned = false;
    users[key].banReason = "";
    users[key].bannedBy = "";
    users[key].bannedAt = "";
    users[key].banExpiresAt = null;
    if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
    logModeration("unban", session.email, key, "user", reason, {});
    sendJSON(res, 200, { ok: true, banned: false, banExpiresAt: null });
  }
}

function handleAdminReportAction(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return; // V76-new: sirf owner ka admin token
  const reportId = typeof data.reportId === "string" ? data.reportId : "";
  const action = typeof data.action === "string" ? data.action : "";
  if (!reportId || (action !== "dismiss" && action !== "ban")) return sendJSON(res, 400, { ok: false, error: "Invalid request." });
  const users = loadUsers();
  const reports = loadReports();
  const idx = reports.findIndex(function(r){ return r && r.id === reportId; });
  if (idx === -1) return sendJSON(res, 400, { ok: false, error: "Report not found." });
  const rep = reports[idx];
  if (action === "ban") {
    const key = findUserKey(users, rep.target);
    if (!key) return sendJSON(res, 400, { ok: false, error: "Reported user not found." });
    if (key.toLowerCase() === APP_OWNER) return sendJSON(res, 400, { ok: false, error: "The app owner cannot be banned." });
    normalizeUser(users[key], users);
    users[key].banned = true;
    users[key].banReason = "Report " + rep.id;
    users[key].bannedBy = session.email;
    users[key].bannedAt = new Date().toISOString();
    users[key].banExpiresAt = null;
    if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not save — please try again." });
    rep.status = "resolved";
    rep.actionTaken = "ban";
    rep.reviewedBy = session.email;
    rep.reviewedAt = new Date().toISOString();
    if (!saveReports(reports)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
    logModeration("report_resolve", session.email, rep.target, "user", rep.reason || "", { reportId: rep.id, note: "", actionTaken: "ban" });
  } else {
    // V93: dismiss ab report DELETE nahi karta — status "dismissed" hota hai, report rehti hai.
    rep.status = "dismissed";
    rep.actionTaken = "dismiss";
    rep.reviewedBy = session.email;
    rep.reviewedAt = new Date().toISOString();
    if (!saveReports(reports)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
    logModeration("report_dismiss", session.email, rep.target, "user", rep.reason || "", { reportId: rep.id, note: "", actionTaken: "dismiss" });
  }
  sendJSON(res, 200, { ok: true, action: action });
}

// ===== V93: Complete Live & Moderation Management System =====
// Sab endpoints sirf owner admin token se; har action moderation.json mein log hota hai.

function handleAdminLiveRooms(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const reports = loadReports();
  const rooms = Object.keys(liveRooms || {}).map(function(roomId){
    const live = liveRooms[roomId];
    const seats = seatsPayload(roomId);
    return {
      roomId: roomId,
      title: live.title || "",
      host: live.host || "",
      hostId: idForUser(live.host),
      hostAvatar: avatarFor(live.host),
      hostLevel: levelForUser(live.host),
      mode: live.mode || "video",
      cat: live.cat || "",
      startedAt: live.startedAt || 0,
      durationMs: Date.now() - (live.startedAt || Date.now()),
      viewerCount: roomViewerCount(roomId),
      viewers: viewersListFor(roomId),
      seats: seats,
      likes: live.likes || 0,
      roomExp: live.roomExp || 0,
      roomLevel: live.roomLevel || 1,
      boosted: (live.boostedUntil || 0) > Date.now(),
      boostedUntil: live.boostedUntil || 0,
      reportsCount: reports.filter(function(r){ return r && r.room === roomId; }).length,
      mutedCount: seats.filter(function(s){ return s && s.hostMuted; }).length
    };
  });
  sendJSON(res, 200, { ok: true, rooms: rooms });
}

function handleAdminEndLive(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const roomId = typeof data.roomId === "string" ? data.roomId.trim() : "";
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  if (!roomId) return sendJSON(res, 400, { ok: false, error: "Please enter a room." });
  const live = liveRooms[roomId];
  if (!live) return sendJSON(res, 400, { ok: false, error: "Live room not found." });
  const host = live.host || "";
  const title = live.title || "";
  endLiveRoom(roomId);
  logModeration("room_terminate", session.email, roomId, "room", reason, { host: host, title: title });
  sendJSON(res, 200, { ok: true, room: roomId });
}

function handleAdminKickParticipant(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const roomId = typeof data.roomId === "string" ? data.roomId.trim() : "";
  const target = typeof data.target === "string" ? data.target.trim() : "";
  const kind = typeof data.kind === "string" ? data.kind.trim() : "";
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  if (!roomId) return sendJSON(res, 400, { ok: false, error: "Please enter a room." });
  const live = liveRooms[roomId];
  if (!live) return sendJSON(res, 400, { ok: false, error: "Live room not found." });
  if (kind !== "guest" && kind !== "viewer") return sendJSON(res, 400, { ok: false, error: "Invalid kind." });
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter who to remove." });
  if (kind === "guest") {
    // target = guest socket id; "guest kick" socket handler jaisa hi kaam.
    if (target === live.hostId) return sendJSON(res, 400, { ok: false, error: "The host cannot be removed." });
    const seat = seatsFor(roomId).find(function(x){ return x && x.guestId === target; });
    if (!seat) return sendJSON(res, 400, { ok: false, error: "Guest not found in this room." });
    const name = seat.name;
    removeJoinRequest(roomId, target);
    if (freeGuestSeat(roomId, target)) { kickFromRoom(roomId, name); io.to(target).emit("guest removed", { room: roomId }); }
    logModeration("participant_remove", session.email, name, "user", reason, { kind: "guest", name: name, room: roomId });
    return sendJSON(res, 200, { ok: true });
  }
  // kind "viewer": target = user name; "kick viewer" socket handler jaisa hi kaam.
  if (live.host && live.host.toLowerCase() === target.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "The host cannot be removed." });
  let found = false;
  for (const [, x] of io.sockets.sockets) {
    const sName = (x.data && x.data.userName) || "";
    if (sName && sName.toLowerCase() === target.toLowerCase() && x.rooms.has(roomId)) found = true;
  }
  if (!found) return sendJSON(res, 400, { ok: false, error: "Viewer not found in this room." });
  kickFromRoom(roomId, target);
  for (const [, x] of io.sockets.sockets) {
    const sName = (x.data && x.data.userName) || "";
    if (sName && sName.toLowerCase() === target.toLowerCase() && x.rooms.has(roomId)) {
      x.leave(roomId);
      if (socketRoom[x.id] === roomId) delete socketRoom[x.id];
      x.emit("you were kicked", { room: roomId, message: "The admin removed you from this live." });
    }
  }
  broadcastViewers(roomId); // V100: admin kick ke baad baqi viewers ko naya count bhejein
  logModeration("participant_remove", session.email, target, "user", reason, { kind: "viewer", name: target, room: roomId });
  sendJSON(res, 200, { ok: true });
}

function handleAdminMuteParticipant(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const roomId = typeof data.roomId === "string" ? data.roomId.trim() : "";
  const target = typeof data.target === "string" ? data.target.trim() : "";
  const muted = !!data.muted;
  const reason = typeof data.reason === "string" ? data.reason.trim().slice(0, 200) : "";
  if (!roomId) return sendJSON(res, 400, { ok: false, error: "Please enter a room." });
  if (!liveRooms[roomId]) return sendJSON(res, 400, { ok: false, error: "Live room not found." });
  if (!target) return sendJSON(res, 400, { ok: false, error: "Please enter who to mute." });
  const seat = seatsFor(roomId).find(function(x){ return x && x.guestId === target; });
  if (!seat) return sendJSON(res, 400, { ok: false, error: "Guest is not seated" });
  seat.hostMuted = muted;
  broadcastSeats(roomId);
  io.to(target).emit("guest mute", { room: roomId, muted: seat.hostMuted });
  logModeration(muted ? "mute" : "unmute", session.email, seat.name, "user", reason, { room: roomId, muted: seat.hostMuted });
  sendJSON(res, 200, { ok: true, muted: seat.hostMuted });
}

function handleAdminModeration(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const action = (params.get("action") || "").trim();
  const qq = (params.get("q") || "").trim().toLowerCase();
  let limit = parseInt(params.get("limit") || "50", 10);
  if (!Number.isFinite(limit) || limit < 1) limit = 50;
  if (limit > 200) limit = 200;
  let offset = parseInt(params.get("offset") || "0", 10);
  if (!Number.isFinite(offset) || offset < 0) offset = 0;
  let logs = loadModeration().slice().reverse();
  if (action && action !== "all") logs = logs.filter(function(e){ return e && e.action === action; }); // V93: "all" = koi filter nahi (client default bhejta hai)
  if (qq) logs = logs.filter(function(e){ return e && typeof e.target === "string" && e.target.toLowerCase().indexOf(qq) !== -1; });
  const total = logs.length;
  sendJSON(res, 200, { ok: true, logs: logs.slice(offset, offset + limit), total: total });
}

function handleAdminBanned(req, res) {
  if (!requireAdminToken(req, null, res)) return;
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry — list se pehle
  const banned = Object.keys(users).filter(function(k){ return users[k] && users[k].banned; }).map(function(k){
    const u = users[k];
    normalizeUser(u, users);
    return { name: k, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : k, id: u.id, avatar: u.avatar || "", level: levelFor(u.xp || 0), coins: u.coins || 0, banned: true, banReason: u.banReason || "", bannedBy: u.bannedBy || "", bannedAt: u.bannedAt || "", banExpiresAt: u.banExpiresAt || null, type: u.banExpiresAt ? "temporary" : "permanent" };
  });
  sendJSON(res, 200, { ok: true, banned: banned });
}

function handleAdminReportReview(req, data, res){
  const session = requireAdminToken(req, data, res);
  if (!session) return;
  const reportId = typeof data.reportId === "string" ? data.reportId : "";
  const action = typeof data.action === "string" ? data.action : "";
  const note = typeof data.note === "string" ? data.note.trim().slice(0, 200) : "";
  if (!reportId || (action !== "review" && action !== "resolve" && action !== "dismiss")) return sendJSON(res, 400, { ok: false, error: "Invalid request." });
  const reports = loadReports();
  const idx = reports.findIndex(function(r){ return r && r.id === reportId; });
  if (idx === -1) return sendJSON(res, 400, { ok: false, error: "Report not found." });
  const rep = reports[idx];
  const status = rep.status || "pending";
  let next = "";
  if (action === "review") {
    if (status !== "pending") return sendJSON(res, 400, { ok: false, error: "Report is already " + status + "." });
    next = "under-review";
  } else if (action === "resolve") {
    if (status !== "pending" && status !== "under-review") return sendJSON(res, 400, { ok: false, error: "Report is already " + status + "." });
    next = "resolved";
  } else {
    if (status !== "pending" && status !== "under-review") return sendJSON(res, 400, { ok: false, error: "Report is already " + status + "." });
    next = "dismissed";
  }
  rep.status = next;
  rep.reviewedBy = session.email;
  rep.reviewedAt = new Date().toISOString();
  rep.resolutionNote = note;
  if (!saveReports(reports)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  const logAction = action === "review" ? "report_review" : action === "resolve" ? "report_resolve" : "report_dismiss";
  logModeration(logAction, session.email, rep.target, "user", rep.reason || "", { reportId: rep.id, note: note, actionTaken: action });
  sendJSON(res, 200, { ok: true, report: rep });
}

// v12: Coins — balance, beans aur rozana claim ki haalat.
function handleGetCoins(req, res) {
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const name = cleanName(new URLSearchParams(q).get("name") || "");
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  if (normalizeUser(users[key], users)) saveUsers(users);
  const u = users[key];
  sendJSON(res, 200, { ok: true, coins: u.coins, beans: u.beans, giftsReceived: u.giftsReceived, canClaim: u.lastClaim !== todayStr() });
}

// v12: Rozana 500 free coins — ek din mein sirf ek dafa.
function handleClaimCoins(data, res) {
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  const u = users[key];
  if (u.lastClaim === todayStr()) {
    return sendJSON(res, 200, { ok: false, error: "You already claimed today's free coins — come back tomorrow.", coins: u.coins });
  }
  const prevClaim = u.coins;
  u.coins += DAILY_COINS;
  u.lastClaim = todayStr();
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Claim could not be saved — please try again." });
  logTx(key, "claim", DAILY_COINS, "Daily free coins", { prevBalance: prevClaim, newBalance: u.coins }); // v73: wallet activity; V94: prev/new
  sendJSON(res, 200, { ok: true, coins: u.coins, claimed: DAILY_COINS });
}

// v12: Gift bhejna — sender ke coins kat te hain, host ke beans barhte hain.
// Demo hosts (Ayesha Khan waghera) asal user nahi hote — un ko gift nahi bhej sakte.
function handleGift(data, res) {
  if (!featureOn("gifts")) return sendJSON(res, 503, { ok: false, error: "Gifts are turned off by the admin.", featureOff: "gifts" }); // V97
  const from = cleanName(data.from);
  const to = cleanName(data.to);
  const gift = typeof data.gift === "string" ? data.gift.trim() : "";
  if (!from) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!to) return sendJSON(res, 400, { ok: false, error: "Please enter who to send the gift to." });
  if (from.toLowerCase() === to.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "You cannot send a gift to yourself." });
  const catGift = catalogGift(gift); // V94: price + enabled catalog se (constant se nahi)
  if (!catGift) return sendJSON(res, 400, { ok: false, error: "Gift not found." });
  if (!catGift.enabled) return sendJSON(res, 400, { ok: false, error: "This gift is disabled." });
  const cost = (typeof catGift.price === "number" && catGift.price > 0) ? Math.floor(catGift.price) : GIFTS[gift];
  const users = loadUsers();
  const fromKey = findUserKey(users, from);
  const toKey = findUserKey(users, to);
  if (!fromKey) return sendJSON(res, 400, { ok: false, error: "Please sign up first." });
  if (!toKey) return sendJSON(res, 400, { ok: false, error: "This is a demo room — gifts can only be sent in a real live." });
  normalizeUser(users[fromKey], users);
  normalizeUser(users[toKey], users);
  // V103: idempotency — wahi key + from + to + gift dobara aaye to dobara charge NA karein, pehla result wapas dein (admin add-coins wala pattern).
  const idemKey = typeof data.idempotencyKey === "string" ? data.idempotencyKey.trim().slice(0, 80) : "";
  if (idemKey) {
    const dup = txCache.find(function(t){ return t && t.key === idemKey && t.type === "gift_sent" && t.user && t.user.toLowerCase() === fromKey.toLowerCase() && t.to === toKey && t.gift === gift; });
    if (dup) return sendJSON(res, 200, { ok: true, coins: users[fromKey].coins, gift: gift, cost: cost, deduped: true, xp: users[fromKey].xp || 0, level: levelFor(users[fromKey].xp || 0), levelUp: null });
  }
  if (users[fromKey].coins < cost) {
    return sendJSON(res, 400, { ok: false, error: "Not enough coins — get 500 free coins daily from Profile.", coins: users[fromKey].coins });
  }
  const prevGiftFrom = users[fromKey].coins;
  const prevGiftTo = users[toKey].coins;
  const prevBeansTo = users[toKey].beans || 0; // V100: receiver ka asal faida beans hai, coins nahi
  users[fromKey].coins -= cost;
  users[toKey].beans += cost;
  users[toKey].giftsReceived += 1;
  // V127: SENDER ki personal level progress — gift bhejne wale ko gift value ke hisaab se XP;
  // receiver ki PERSONAL level gift se nahi badhti (us ka faida beans + giftsReceived hai).
  const senderXpBefore = users[fromKey].xp || 0;
  const senderLevelBefore = levelFor(senderXpBefore);
  users[fromKey].xp = senderXpBefore + giftSenderXp(cost);
  const senderLevelAfter = levelFor(users[fromKey].xp);
  const senderLevelUp = senderLevelAfter > senderLevelBefore ? { from: senderLevelBefore, to: senderLevelAfter } : null;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Gift could not be saved — please try again." });
  logTx(fromKey, "gift_sent", -cost, "Gift " + gift + " to " + toKey, { prevBalance: prevGiftFrom, newBalance: users[fromKey].coins, key: idemKey, to: toKey, gift: gift }); // v73: wallet activity; V94: prev/new; V103: idempotency key + to/gift
  logTx(toKey, "gift_received", cost, "Gift " + gift + " from " + fromKey + " (+" + cost + " beans)", { prevBalance: prevGiftTo, newBalance: users[toKey].coins, prevBeans: prevBeansTo, newBeans: users[toKey].beans }); // V100: receiver ke coins nahi badalte — beans badalte hain, wahi log hon
  giftTokens.push({ id: 'gt-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 8), from: from, to: to, gift: gift, cost: cost, time: Date.now() }); // V109: token id — PK duplicate-score prevention
  if (giftTokens.length > 200) giftTokens.splice(0, giftTokens.length - 200);
  giftLogCache.push({ from: from, to: to, gift: gift, cost: cost, time: Date.now() }); // v66: gift history — Gifts sent tab
  if (giftLogCache.length > 5000) giftLogCache.splice(0, giftLogCache.length - 5000);
  saveGiftLog(giftLogCache);
  sendJSON(res, 200, { ok: true, coins: users[fromKey].coins, gift: gift, cost: cost, xp: users[fromKey].xp, level: senderLevelAfter, xpToNext: senderLevelAfter >= 100 ? 0 : 100 - (users[fromKey].xp % 100), levelUp: senderLevelUp }); // V127: sender XP/level + level-up flag
}

// v13: Profile — number ID, asli followers/following, location (sirf jab on ho).
function handleGetProfile(req, res) {
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const name = cleanName(params.get("name") || "");
  const viewer = cleanName(params.get("viewer") || "");
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  if (normalizeUser(users[key], users)) saveUsers(users);
  const u = users[key];
  const followers = Array.isArray(u.followers) ? u.followers : [];
  const following = Array.isArray(u.following) ? u.following : [];
  // v14: private account — doosron se location aur lists chhupayein.
  const isSelf = viewer && viewer.toLowerCase() === key.toLowerCase();
  const hidden = !!u.privateAccount && !isSelf;
  let isFollowing = false;
  if (viewer) {
    const vKey = findUserKey(users, viewer);
    if (vKey) {
      normalizeUser(users[vKey], users);
      const vFollowing = Array.isArray(users[vKey].following) ? users[vKey].following : [];
      isFollowing = vFollowing.some((n) => n.toLowerCase() === key.toLowerCase());
    }
  }
  // V134: Friends = mutual follows (intersection, case-insensitive); gift stats — giftLogCache (gifts.json, most recent 5000) se, sent/received dono ek hi source se.
  var _flLower = followers.map(function(n){ return String(n).toLowerCase(); });
  var friendsList = following.filter(function(n){ return _flLower.indexOf(String(n).toLowerCase()) !== -1; });
  var giftSent = { count: 0, value: 0 };
  var giftReceived = { count: 0, value: 0 };
  (giftLogCache || []).forEach(function(g){
    if (!g) return;
    if (g.from && String(g.from).toLowerCase() === key.toLowerCase()) { giftSent.count++; giftSent.value += (typeof g.cost === "number" ? g.cost : 0); }
    if (g.to && String(g.to).toLowerCase() === key.toLowerCase()) { giftReceived.count++; giftReceived.value += (typeof g.cost === "number" ? g.cost : 0); }
  });
  const xp = u.xp || 0;
  // v17: Online status — lastSeen 3 minute ke andar ho to online. hideOnline
  // par doosron ko kuch nahi dikhta; hideActive par sirf "last seen" waqt chhupta hai.
  const lastSeenMin = (typeof u.lastSeen === "number" && u.lastSeen > 0) ? Math.floor((Date.now() - u.lastSeen) / 60000) : null;
  const online = isSelf ? true : (u.hideOnline ? null : (lastSeenMin !== null && lastSeenMin < 3));
  const lastActiveMin = isSelf ? (lastSeenMin === null ? 0 : lastSeenMin) : (u.hideOnline || u.hideActive ? null : lastSeenMin);
  sendJSON(res, 200, {
    ok: true, name: key, id: u.id, displayName: (u.displayName && u.displayName.trim()) ? u.displayName : key, idChanged: !!u.idChanged, avatar: u.avatar || "",
    followers: followers.length, following: following.length,
    followersList: hidden ? [] : followers.slice(0, 200),
    followingList: hidden ? [] : following.slice(0, 200),
    followersDisplayNames: hidden ? [] : followers.slice(0, 200).map(displayNameFor), // V115: parallel display names — follow lists mein email key kabhi na dikhe
    followingDisplayNames: hidden ? [] : following.slice(0, 200).map(displayNameFor),
    friends: friendsList.length,
    friendsList: hidden ? [] : friendsList.slice(0, 200),
    friendsDisplayNames: hidden ? [] : friendsList.slice(0, 200).map(displayNameFor), // V134: mutual friends — private par hidden
    giftSent: giftSent, giftReceived: giftReceived, isOwner: isSelf, // V134: gift stats (gifts.json window, most recent 5000) + owner flag
    beans: u.beans || 0, giftsReceived: u.giftsReceived || 0, coins: u.coins || 0, vip: vipStatus(u), // V100: profile mein coins + VIP status bhi (pehle ghayab the)
    bio: u.bio || "", cover: u.cover || "", likesReceived: u.likesReceived || 0, activeBadge: u.activeBadge || "",
    lang: u.lang || "en", notifFollows: u.notifFollows !== false, notifGifts: u.notifGifts !== false, notifLikes: u.notifLikes !== false, notifMessages: u.notifMessages !== false, notifAnnouncements: u.notifAnnouncements !== false, soundOn: u.soundOn !== false,
    country: (u.locationOn && !hidden) ? (u.country || "") : "",
    city: (u.locationOn && !hidden) ? (u.city || "") : "",
    locationOn: !!u.locationOn && !hidden, isFollowing: isFollowing,
    xp: xp, level: levelFor(xp), xpToNext: levelFor(xp) >= 100 ? 0 : 100 - (xp % 100),
    livesHosted: u.livesHosted || 0,
    privateAccount: !!u.privateAccount, allowFollow: u.allowFollow !== false,
    online: online, lastActiveMin: lastActiveMin,
    hideOnline: isSelf ? !!u.hideOnline : undefined,
    hideActive: isSelf ? !!u.hideActive : undefined,
    dndStrangers: isSelf ? !!u.dndStrangers : undefined
  });
}

// v13: Follow / Unfollow — dono taraf ki lists update hoti hain.
function handleFollow(data, res, unfollow) {
  if (!featureOn("follow")) return sendJSON(res, 503, { ok: false, error: "Following is turned off by the admin.", featureOff: "follow" }); // V97
  const from = cleanName(data.from || data.name); // V114: saare client {name, to} bhejte hain — "from" bhi accept karein (warna Follow hamesha 400 deta tha)
  const to = cleanName(data.to);
  if (!from) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!to) return sendJSON(res, 400, { ok: false, error: "Please enter who to follow." });
  if (from.toLowerCase() === to.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "You cannot follow yourself." });
  const users = loadUsers();
  const fromKey = findUserKey(users, from);
  const toKey = findUserKey(users, to);
  if (!fromKey) return sendJSON(res, 400, { ok: false, error: "Please sign up first." });
  if (!toKey) return sendJSON(res, 400, { ok: false, error: "User not found — only real accounts can be followed." });
  normalizeUser(users[fromKey], users);
  normalizeUser(users[toKey], users);
  if (!unfollow && users[toKey].allowFollow === false) return sendJSON(res, 400, { ok: false, error: "This user does not accept new followers." });
  if (!unfollow && (hasBlocked(toKey, fromKey) || hasBlocked(fromKey, toKey))) return sendJSON(res, 400, { ok: false, error: "You cannot follow this user." }); // V100: block ke baad follow band — dono taraf se
  if (unfollow) {
    users[fromKey].following = users[fromKey].following.filter((n) => n.toLowerCase() !== toKey.toLowerCase());
    users[toKey].followers = users[toKey].followers.filter((n) => n.toLowerCase() !== fromKey.toLowerCase());
  } else {
    if (!users[fromKey].following.some((n) => n.toLowerCase() === toKey.toLowerCase())) users[fromKey].following.push(toKey);
    if (!users[toKey].followers.some((n) => n.toLowerCase() === fromKey.toLowerCase())) {
      users[toKey].followers.push(fromKey);
      users[toKey].xp = (users[toKey].xp || 0) + 5; // v14: naya follower = +5 XP
    }
  }
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, isFollowing: !unfollow, followers: users[toKey].followers.length, following: users[fromKey].following.length });
}

// V134: Profile lists — friends / following / fans (rows ke saath: avatar, display name, ID, level, viewer-follow state). /api/profile ke lists sirf naam dete hain; yeh endpoint rows deta hai.
function handleGetProfileLists(req, res) {
  const q = req.url.includes("?") ? req.url.split("?")[1] : "";
  const params = new URLSearchParams(q);
  const name = cleanName(params.get("name") || "");
  const viewer = cleanName(params.get("viewer") || "");
  const list = String(params.get("list") || "").toLowerCase();
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (list !== "friends" && list !== "following" && list !== "fans") return sendJSON(res, 400, { ok: false, error: "Unknown list." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  if (normalizeUser(users[key], users)) saveUsers(users);
  const u = users[key];
  const followers = Array.isArray(u.followers) ? u.followers : [];
  const following = Array.isArray(u.following) ? u.following : [];
  const isSelf = viewer && viewer.toLowerCase() === key.toLowerCase();
  const hidden = !!u.privateAccount && !isSelf;
  if (hidden) return sendJSON(res, 200, { ok: true, hidden: true, list: list, name: key, count: 0, rows: [] });
  var keys;
  if (list === "friends") {
    var fl = followers.map(function(n){ return String(n).toLowerCase(); });
    keys = following.filter(function(n){ return fl.indexOf(String(n).toLowerCase()) !== -1; });
  } else keys = (list === "following" ? following : followers).slice();
  const vKey = viewer ? findUserKey(users, viewer) : null;
  const vFollowing = (vKey && Array.isArray(users[vKey].following)) ? users[vKey].following.map(function(n){ return String(n).toLowerCase(); }) : [];
  const rows = [];
  for (let i = 0; i < keys.length && rows.length < 200; i++) {
    const rk = findUserKey(users, keys[i]);
    if (!rk) continue;
    const ru = users[rk];
    const rl = String(rk).toLowerCase();
    rows.push({
      name: rk,
      displayName: displayNameFor(rk),
      id: (ru.id !== undefined && ru.id !== null) ? ru.id : "",
      avatar: ru.avatar || "",
      level: levelFor(ru.xp || 0),
      isFollowing: vFollowing.indexOf(rl) !== -1,
      isFriend: followers.some(function(n){ return String(n).toLowerCase() === rl; }) && following.some(function(n){ return String(n).toLowerCase() === rl; }),
      isSelf: viewer ? (rl === String(viewer).toLowerCase()) : false
    });
  }
  sendJSON(res, 200, { ok: true, hidden: false, list: list, name: key, count: rows.length, rows: rows });
}

// V134: Apna follower hatayein — sirf apni list (actor == list owner, is liye koi doosre ki list modify nahi ho sakti; /api/follow jaisa bare-name trust — D1 dedicated auth project ab bhi pending, is liye yahan session invent nahi kiya).
function handleRemoveFollower(data, res) {
  const name = cleanName(data.name);
  const follower = cleanName(data.follower);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (!follower) return sendJSON(res, 400, { ok: false, error: "Please enter who to remove." });
  if (name.toLowerCase() === follower.toLowerCase()) return sendJSON(res, 400, { ok: false, error: "You cannot remove yourself." });
  const users = loadUsers();
  const nameKey = findUserKey(users, name);
  const folKey = findUserKey(users, follower);
  if (!nameKey) return sendJSON(res, 400, { ok: false, error: "Please sign up first." });
  if (!folKey) return sendJSON(res, 400, { ok: false, error: "User not found." });
  normalizeUser(users[nameKey], users);
  normalizeUser(users[folKey], users);
  if (!users[nameKey].followers.some(function(n){ return String(n).toLowerCase() === folKey.toLowerCase(); })) return sendJSON(res, 400, { ok: false, error: "This user is not your follower." });
  users[nameKey].followers = users[nameKey].followers.filter(function(n){ return String(n).toLowerCase() !== folKey.toLowerCase(); });
  users[folKey].following = users[folKey].following.filter(function(n){ return String(n).toLowerCase() !== nameKey.toLowerCase(); });
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  var fl2 = users[nameKey].followers.map(function(n){ return String(n).toLowerCase(); });
  var friends = users[nameKey].following.filter(function(n){ return fl2.indexOf(String(n).toLowerCase()) !== -1; }).length;
  sendJSON(res, 200, { ok: true, followers: users[nameKey].followers.length, friends: friends });
}

// v13: Location — sirf jab user khud on kare; band ho to profile par chhupta hai.
function handleLocation(data, res) {
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const locationOn = data.locationOn === true;
  const country = typeof data.country === "string" ? data.country.trim().slice(0, 60) : "";
  const city = typeof data.city === "string" ? data.city.trim().slice(0, 60) : "";
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  users[key].locationOn = locationOn;
  if (locationOn) { users[key].country = country; users[key].city = city; }
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Location could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, locationOn: users[key].locationOn, country: users[key].country, city: users[key].city });
}

// v14: Live khatam — host ko +20 XP aur livesHosted +1.
function handleLiveEnded(data, res) {
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  users[key].xp = (users[key].xp || 0) + 20;
  users[key].livesHosted = (users[key].livesHosted || 0) + 1;
  // v73: past lives history save karein (title, date, duration, viewers, likes, gifts).
  try {
    const lives = loadLives();
    lives.push({ host: key, title: (typeof data.title === "string" && data.title.trim() ? data.title.trim().slice(0, 80) : "Live"), date: Date.now(), durationSec: Math.max(0, parseInt(data.durationSec, 10) || 0), viewers: Math.max(0, parseInt(data.viewers, 10) || 0), likes: Math.max(0, parseInt(data.likes, 10) || 0), gifts: Math.max(0, parseInt(data.gifts, 10) || 0) });
    if (lives.length > 500) lives.splice(0, lives.length - 500);
    saveLives(lives);
  } catch (e) {}
  // v73: referral reward — referred user ki pehli live par referrer ko +500 coins (verified condition, ek dafa).
  try {
    if (users[key].referredBy && !users[key].refRewarded && users[key].livesHosted === 1) {
      const refKey = findUserKey(users, users[key].referredBy);
      if (refKey) {
        normalizeUser(users[refKey], users);
        const prevRefCoins = (users[refKey].coins || 0);
        users[refKey].coins = prevRefCoins + 500;
        users[key].refRewarded = true;
        logTx(refKey, "referral", 500, "Referral reward — " + key + " hosted their first live", { prevBalance: prevRefCoins, newBalance: users[refKey].coins }); // V94: prev/new
      }
    }
  } catch (e) {}
  flushLikes();
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, xp: users[key].xp, level: levelFor(users[key].xp), livesHosted: users[key].livesHosted });
}

// v14: Privacy settings — private account aur follow ki ijazat.
function handlePrivacy(data, res) {
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  normalizeUser(users[key], users);
  if (typeof data.privateAccount === "boolean") users[key].privateAccount = data.privateAccount;
  if (typeof data.allowFollow === "boolean") users[key].allowFollow = data.allowFollow;
  if (typeof data.hideOnline === "boolean") users[key].hideOnline = data.hideOnline;
  if (typeof data.hideActive === "boolean") users[key].hideActive = data.hideActive;
  if (typeof data.dndStrangers === "boolean") users[key].dndStrangers = data.dndStrangers;
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  sendJSON(res, 200, { ok: true, privateAccount: !!users[key].privateAccount, allowFollow: users[key].allowFollow !== false, hideOnline: !!users[key].hideOnline, hideActive: !!users[key].hideActive, dndStrangers: !!users[key].dndStrangers });
}

// v15: Ranking — sab se zyada XP wale top 20 users.
function handleGetRanking(req, res) {
  const users = loadUsers();
  let changed = false;
  const arr = Object.keys(users).map((k) => {
    const u = users[k];
    if (normalizeUser(u, users)) changed = true; // v18: purane account ko bhi apni ID mile
    if (typeof u.xp !== "number") u.xp = 0;
    return { name: k, displayName: displayNameFor(k), id: u.id, xp: u.xp || 0, level: levelFor(u.xp), followers: Array.isArray(u.followers) ? u.followers.length : 0, avatar: u.avatar || "" }; // V115: displayName — server-side resolve
  });
  if (changed) saveUsers(users);
  arr.sort((a, b) => b.xp - a.xp);
  sendJSON(res, 200, { ok: true, ranking: arr.slice(0, 20) });
}

// v66: Gifts sent — host ko kis ne kitne gift bheje (Live/Daily/Weekly/Monthly/Yearly).
function handleGetGiftsSent(req, res) {
  let q = {};
  try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const host = (q.host || "").trim();
  const period = (q.period || "live").trim().toLowerCase();
  const roomId = (q.room || "").trim();
  if (!host) return sendJSON(res, 400, { ok: false, error: "Host is required." });
  const now = new Date();
  let since = 0;
  if (period === "daily") { since = new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime(); }
  else if (period === "weekly") { const d = new Date(now.getFullYear(), now.getMonth(), now.getDate()); const dow = (d.getDay() + 6) % 7; d.setDate(d.getDate() - dow); since = d.getTime(); }
  else if (period === "monthly") { since = new Date(now.getFullYear(), now.getMonth(), 1).getTime(); }
  else if (period === "yearly") { since = new Date(now.getFullYear(), 0, 1).getTime(); }
  else { const live = roomId && liveRooms[roomId]; since = (live && live.startedAt) || new Date(now.getFullYear(), now.getMonth(), now.getDate()).getTime(); }
  const bySender = {};
  giftLogCache.forEach(function(g){
    if (!g || !g.to || g.to.toLowerCase() !== host.toLowerCase()) return;
    if ((g.time || 0) < since) return;
    const key = (g.from || "").toLowerCase();
    if (!bySender[key]) bySender[key] = { name: g.from || "Guest", total: 0, count: 0 };
    bySender[key].total += g.cost || 0;
    bySender[key].count += 1;
  });
  const list = Object.keys(bySender).map(function(k){
    const e = bySender[k];
    return { name: e.name, displayName: displayNameFor(e.name), avatar: avatarFor(e.name), level: levelForUser(e.name), total: e.total, count: e.count }; // V115: displayName — server-side resolve
  }).sort(function(a, b){ return (b.total - a.total) || (b.count - a.count); }).slice(0, 50);
  sendJSON(res, 200, { ok: true, period: period, since: since, list: list });
}

// v15: Password change.
function handleChangePassword(data, res) {
  const name = cleanName(data.name);
  const oldPass = typeof data.oldPassword === "string" ? data.oldPassword : "";
  const newPass = typeof data.newPassword === "string" ? data.newPassword : "";
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  if (newPass.length < 4) return sendJSON(res, 400, { ok: false, error: "Password must be at least 4 characters." });
  const users = loadUsers();
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name — please sign up first." });
  if (!verifyPassword(oldPass, users[key].pass)) return sendJSON(res, 400, { ok: false, error: "Wrong password." }); // V76-new: scrypt + legacy
  users[key].pass = hashPassword(newPass);
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved — please try again." });
  sendJSON(res, 200, { ok: true });
}

// v17: Heartbeat — app khuli rehte har 60 second mein lastSeen update (online status).
function handleHeartbeat(data, res) {
  const name = cleanName(data.name);
  if (!name) return sendJSON(res, 400, { ok: false, error: "Please enter a name." });
  const users = loadUsers();
  if (sweepExpiredBans(users)) saveUsers(users); // V93: temp ban ki expiry — banned check se pehle
  const key = findUserKey(users, name);
  if (!key) return sendJSON(res, 400, { ok: false, error: "No account with this name." });
  if (users[key].banned) { sendJSON(res, 200, { ok: false, banned: true }); return; } // v77: banned user ko heartbeat se logout
  users[key].lastSeen = Date.now();
  if (!saveUsers(users)) return sendJSON(res, 500, { ok: false, error: "Could not be saved." });
  sendJSON(res, 200, { ok: true });
}

function handleRequest(req, res) {
  const url = req.url.split("?")[0];

  if (req.method === "POST" && url === "/api/music/upload") { handleMusicUpload(req, res); return; } // V109: raw audio bytes (JSON body cap se bahar — 12MB tak)
  if (req.method === "POST" && (url === "/api/register" || url === "/api/login" || url === "/api/block" || url === "/api/unblock" || url === "/api/report" || url === "/api/coins/claim" || url === "/api/gift" || url === "/api/follow" || url === "/api/unfollow" || url === "/api/remove-follower" || url === "/api/location" || url === "/api/live-ended" || url === "/api/privacy" || url === "/api/change-password" || url === "/api/heartbeat" || url === "/api/avatar" || url === "/api/bio" || url === "/api/profile" || url === "/api/cover" || url === "/api/badge" || url === "/api/schedule" || url === "/api/schedule/delete" || url === "/api/dm" || url === "/api/dm/read" || url === "/api/deactivate" || url === "/api/ticket" || url === "/api/settings" || url === "/api/daily-claim" || url === "/api/admin/ban" || url === "/api/admin/report-action" || url === "/api/auth/check-identifier" || url === "/api/auth/send-otp" || url === "/api/auth/verify-otp" || url === "/api/auth/signup" || url === "/api/auth/login" || url === "/api/auth/forgot-send-otp" || url === "/api/auth/reset-password" || url === "/api/auth/google" || url === "/api/auth/google-complete" || url === "/api/auth/link-email" || url === "/api/admin/setup" || url === "/api/admin/login" || url === "/api/admin/logout" || url === "/api/admin/reset-user-password" || url === "/api/admin/add-coins" || url === "/api/admin/deduct-coins" || url === "/api/admin/gift" || url === "/api/admin/vip-plan" || url === "/api/admin/vip-grant" || url === "/api/admin/vip-revoke" || url === "/api/admin/end-live" || url === "/api/admin/kick-participant" || url === "/api/admin/mute-participant" || url === "/api/admin/report-review" || url === "/api/admin/notifications/preview" || url === "/api/admin/notifications" || url === "/api/admin/notifications/cancel" || url === "/api/admin/notifications/retry" || url === "/api/notifications/read" || url === "/api/notifications/read-all" || url === "/api/admin/settings" || url === "/api/admin/legal" || url === "/api/push/register" || url === "/api/push/unregister" || url === "/api/admin/refresh" || url === "/api/admin/revoke-all" || url === "/api/owner/verify" || url === "/api/owner/link-gmail/send-otp" || url === "/api/owner/link-gmail/confirm" || url === "/api/owner/change-password" || url === "/api/admin/change-password")) { // V96: notifications; V97: app settings + legal; V99: push register/unregister; V102: admin refresh/revoke-all; V103: /api/admin/migrate hata diya; V119: owner verify/link-gmail/change-password + admin change-password
    readBody(req).then((data) => {
      if (url === "/api/register") handleRegister(data, res);
      else if (url === "/api/login") handleLogin(req, data, res); // V100: req bhi — rate limit ke liye
      else if (url === "/api/block") handleBlock(data, res);
      else if (url === "/api/unblock") handleUnblock(data, res);
      else if (url === "/api/coins/claim") handleClaimCoins(data, res);
      else if (url === "/api/gift") handleGift(data, res);
      else if (url === "/api/follow") handleFollow(data, res, false);
      else if (url === "/api/unfollow") handleFollow(data, res, true);
      else if (url === "/api/remove-follower") handleRemoveFollower(data, res); // V134: apna follower hatayein
      else if (url === "/api/location") handleLocation(data, res);
      else if (url === "/api/live-ended") handleLiveEnded(data, res);
      else if (url === "/api/privacy") handlePrivacy(data, res);
      else if (url === "/api/change-password") handleChangePassword(data, res);
      else if (url === "/api/heartbeat") handleHeartbeat(data, res);
      else if (url === "/api/avatar") handleAvatar(data, res);
      else if (url === "/api/bio") handleBio(data, res); // v73
      else if (url === "/api/profile") handleProfileUpdate(data, res); // v76: Edit Profile — display name + bio + one-time ID change
      else if (url === "/api/cover") handleCover(data, res); // v73
      else if (url === "/api/badge") handleBadge(data, res); // v73
      else if (url === "/api/schedule") handleSchedule(data, res); // v73
      else if (url === "/api/schedule/delete") handleScheduleDelete(data, res); // v73
      else if (url === "/api/dm") handleDM(data, res); // v73
      else if (url === "/api/dm/read") handleDMRead(data, res); // v73
      else if (url === "/api/deactivate") handleDeactivate(data, res); // v73
      else if (url === "/api/ticket") handleTicket(data, res); // v73
      else if (url === "/api/daily-claim") handleDailyClaim(data, res); // v74
      else if (url === "/api/admin/ban") handleAdminBan(req, data, res); // v77: Admin Panel — ban/unban
      else if (url === "/api/admin/report-action") handleAdminReportAction(req, data, res); // v77: Admin Panel — report dismiss/ban
      else if (url === "/api/auth/check-identifier") handleAuthCheckIdentifier(data, res); // V76-new: email/username check
      else if (url === "/api/auth/send-otp") handleAuthSendOtp(data, res); // V76-new: OTP bhejein
      else if (url === "/api/auth/verify-otp") handleAuthVerifyOtp(data, res); // V76-new: OTP verify
      else if (url === "/api/auth/signup") handleAuthSignup(data, res); // V76-new: email signup
      else if (url === "/api/auth/login") handleAuthLogin(req, data, res); // V76-new: email/username login — V100: req bhi, rate limit ke liye
      else if (url === "/api/auth/forgot-send-otp") handleAuthForgotSendOtp(data, res); // V76-new: forgot password OTP
      else if (url === "/api/auth/reset-password") handleAuthResetPassword(data, res); // V76-new: password reset
      else if (url === "/api/auth/google") handleAuthGoogle(data, res); // V76-new: Google sign-in
      else if (url === "/api/auth/google-complete") handleAuthGoogleComplete(data, res); // V76-new: Google profile setup
      else if (url === "/api/auth/link-email") handleAuthLinkEmail(data, res); // V76-new: purane account mein email link (migration)
      else if (url === "/api/admin/setup") handleAdminSetup(req, data, res); // V76-new: admin password setup (owner email, ek dafa) — V89: rate-limited
      else if (url === "/api/admin/login") handleAdminLogin(req, data, res); // V76-new: admin login (owner) — V89: rate-limited
      else if (url === "/api/admin/logout") handleAdminLogout(req, data, res); // V76-new: admin logout — V102: cookie session delete + cookies clear
      else if (url === "/api/admin/refresh") handleAdminRefresh(req, res); // V102: access cookie renew (refresh rotation)
      else if (url === "/api/admin/revoke-all") handleAdminRevokeAll(req, data, res); // V102: Owner ke saare sessions revoke
      else if (url === "/api/admin/reset-user-password") handleAdminResetUserPassword(req, data, res); // V76-new: admin user password reset
      else if (url === "/api/admin/add-coins") handleAdminAddCoins(req, data, res); // V79: owner kisi user ke wallet mein coins add karein
      else if (url === "/api/admin/deduct-coins") handleAdminDeductCoins(req, data, res); // V94: owner coins deduct karein (reason lazmi, negative nahi)
      else if (url === "/api/admin/gift") handleAdminGift(req, data, res); // V94: gift create/edit (catalog)
      else if (url === "/api/admin/vip-plan") handleAdminVipPlan(req, data, res); // V94: VIP plan create/edit
      else if (url === "/api/admin/vip-grant") handleAdminVipGrant(req, data, res); // V94: VIP grant karein
      else if (url === "/api/admin/vip-revoke") handleAdminVipRevoke(req, data, res); // V94: VIP revoke karein
      else if (url === "/api/admin/end-live") handleAdminEndLive(req, data, res); // V93: admin live khatam kare
      else if (url === "/api/admin/kick-participant") handleAdminKickParticipant(req, data, res); // V93: admin guest/viewer nikale
      else if (url === "/api/admin/mute-participant") handleAdminMuteParticipant(req, data, res); // V93: admin guest mute/unmute kare
      else if (url === "/api/admin/report-review") handleAdminReportReview(req, data, res); // V93: report lifecycle (review/resolve/dismiss)
      else if (url === "/api/admin/notifications/preview") handleAdminNotifPreview(req, data, res); // V96: recipient count preview
      else if (url === "/api/admin/notifications") handleAdminNotifCreate(req, data, res); // V96: notification create (now/schedule)
      else if (url === "/api/admin/notifications/cancel") handleAdminNotifCancel(req, data, res); // V96: scheduled cancel
      else if (url === "/api/admin/notifications/retry") handleAdminNotifRetry(req, data, res); // V96: failed retry (missing only)
      else if (url === "/api/notifications/read") handleNotifRead(data, res); // V96: mark one read
      else if (url === "/api/push/register") handlePushRegister(data, res); // V99: device token register
      else if (url === "/api/push/unregister") handlePushUnregister(data, res); // V99: device token unregister
      else if (url === "/api/notifications/read-all") handleNotifReadAll(data, res); // V96: mark all read
      else if (url === "/api/admin/settings") handleAdminSettingsSave(req, data, res); // V97: settings save (section-wise)
      else if (url === "/api/admin/change-password") handleAdminChangePassword(req, data, res); // V119: Change Admin Panel Password (owner-only, admin session)
      else if (url === "/api/owner/verify") handleOwnerVerify(req, data, res); // V119: Owner Settings unlock (owner password verify)
      else if (url === "/api/owner/link-gmail/send-otp") handleOwnerLinkSendOtp(req, data, res); // V119: Owner Gmail link — OTP bhejein
      else if (url === "/api/owner/link-gmail/confirm") handleOwnerLinkConfirm(req, data, res); // V119: Owner Gmail link — OTP verify + link
      else if (url === "/api/owner/change-password") handleOwnerChangePassword(req, data, res); // V119: Change Owner Account Password (Admin password se alag)
      else if (url === "/api/admin/legal") handleAdminLegalSave(req, data, res); // V97: legal publish (new revision)
      else if (url === "/api/settings") handleSettings(data, res); // v73
      else handleReport(data, res);
    }).catch((e) => { // V100: "Body too big" = 413, baaki invalid data = 400
      if (e && e.message === "Body too big") return sendJSON(res, 413, { ok: false, error: "Request is too big — please send a smaller file." });
      sendJSON(res, 400, { ok: false, error: "Invalid data sent." });
    });
    return;
  }

  // v8: blocked list aur reports padhna (GET).
  if (req.method === "GET" && url.startsWith("/avatars/")) { handleGetAvatar(req, res); return; } // v24
  if (req.method === "GET" && url.startsWith("/covers/")) { handleGetCover(req, res); return; } // v73: cover photos
  if (req.method === "GET" && url === "/api/blocks") { handleGetBlocks(req, res); return; }
  if (req.method === "GET" && url === "/api/coins") { handleGetCoins(req, res); return; }
  if (req.method === "GET" && url === "/api/profile") { handleGetProfile(req, res); return; }
  if (req.method === "GET" && url === "/api/profile-lists") { handleGetProfileLists(req, res); return; } // V134: friends/following/fans rows
  if (req.method === "GET" && url === "/api/ranking") { handleGetRanking(req, res); return; }
  if (req.method === "GET" && url === "/api/gifts-sent") { handleGetGiftsSent(req, res); return; } // v66: Gifts sent tab
  if (req.method === "GET" && url === "/api/gifts-received") { handleGetGiftsReceived(req, res); return; } // v73: My Gifts page
  if (req.method === "GET" && url === "/api/schedules") { handleGetSchedules(req, res); return; } // v73: Live Schedule
  if (req.method === "GET" && url === "/api/lives") { handleGetLives(req, res); return; } // v73: My Past Lives
  if (req.method === "GET" && url === "/api/dms") { handleGetDMs(req, res); return; } // v73: Messages list
  if (req.method === "GET" && url === "/api/dm") { handleGetDM(req, res); return; } // v73: DM thread
  if (req.method === "GET" && url === "/api/transactions") { handleGetTx(req, res); return; } // v73: Wallet activity
  if (req.method === "GET" && url === "/api/tickets") { handleGetTickets(req, res); return; } // v73: Help & Support tickets
  if (req.method === "GET" && url === "/api/daily") { handleGetDaily(req, res); return; } // v74: Daily Tasks
  if (req.method === "GET" && url === "/api/referral") { handleGetReferral(req, res); return; } // v73: Invite Friends
  if (req.method === "GET" && url === "/api/leaderboard") { handleGetLeaderboard(req, res); return; } // v73: Ranking (hosts/gifters/fans, weekly/monthly)
  if (req.method === "GET" && url === "/api/reports") { handleGetReports(req, res); return; }
  if (req.method === "GET" && url === "/api/gifts") { handleGetGifts(req, res); return; } // V94: public gift catalog (live room tray)
  if (req.method === "GET" && url === "/api/pk-history") { handleGetPkHistory(req, res); return; } // V109: PK history
  if (req.method === "GET" && url === "/api/room-stats") { handleGetRoomStats(req, res); return; } // V109: room stats (duration/peak/gifts/PK/guests)
  if (req.method === "GET" && url === "/api/gift-history") { handleGetGiftHistory(req, res); return; } // V109: in-room gift history (individual transactions)
  if (req.method === "GET" && url === "/api/music-library") { sendJSON(res, 200, { ok: true, tracks: MUSIC_LIBRARY, categories: MUSIC_CATEGORIES }); return; } // V109: built-in sample library
  if (req.method === "GET" && url.startsWith("/music-file/")) { handleGetMusicFile(req, res); return; } // V109: host-uploaded track serve
  if (req.method === "GET" && url.startsWith("/api/admin/verify")) { handleAdminVerify(req, res); return; } // V88: admin token verify (panel guard)
  if (req.method === "GET" && url === "/api/admin/security") { handleAdminSecurity(req, res); return; } // V119: designated Admin Gmail (read-only, owner-only)
  if (req.method === "GET" && url.startsWith("/api/admin/stats")) { handleAdminStats(req, res); return; } // v77: Admin Panel
  if (req.method === "GET" && url.startsWith("/api/admin/users")) { handleAdminUsers(req, res); return; } // v77: Admin Panel
  if (req.method === "GET" && (url === "/api/admin/user" || url.startsWith("/api/admin/user?"))) { handleAdminUser(req, res); return; } // V95: ek user ki poori detail (View button) — "/api/admin/users" se pehle NA rakhein (prefix takraar)
  if (req.method === "GET" && url.startsWith("/api/admin/reports")) { handleAdminReports(req, res); return; } // v77: Admin Panel
  if (req.method === "GET" && url.startsWith("/api/admin/live-rooms")) { handleAdminLiveRooms(req, res); return; } // V93: admin live rooms
  if (req.method === "GET" && url.startsWith("/api/admin/moderation")) { handleAdminModeration(req, res); return; } // V93: moderation audit log
  if (req.method === "GET" && url.startsWith("/api/admin/banned")) { handleAdminBanned(req, res); return; } // V93: banned users list
  if (req.method === "GET" && url.startsWith("/api/admin/wallet")) { handleAdminWallet(req, res); return; } // V94: coins & wallet stats + list
  if (req.method === "GET" && url.startsWith("/api/admin/transactions")) { handleAdminTransactions(req, res); return; } // V94: transaction history
  if (req.method === "GET" && url.startsWith("/api/admin/tx-analytics")) { handleAdminTxAnalytics(req, res); return; } // V94: daily/weekly/monthly analytics
  if (req.method === "GET" && url.startsWith("/api/admin/gifts")) { handleAdminGifts(req, res); return; } // V94: gift catalog (admin)
  if (req.method === "GET" && url.startsWith("/api/admin/gift-history")) { handleAdminGiftHistory(req, res); return; } // V94: gift sending history
  if (req.method === "GET" && url.startsWith("/api/admin/vip-plans")) { handleAdminVipPlans(req, res); return; } // V94: VIP plans
  if (req.method === "GET" && url.startsWith("/api/admin/vip-users")) { handleAdminVipUsers(req, res); return; } // V94: VIP users
  if (req.method === "GET" && url.startsWith("/api/admin/levels")) { handleAdminLevels(req, res); return; } // V94: level distribution
  if (req.method === "GET" && url.startsWith("/api/admin/rewards")) { handleAdminRewards(req, res); return; } // V94: daily tasks + claim stats
  if (req.method === "GET" && url.startsWith("/api/admin/notifications-analytics")) { handleAdminNotifAnalytics(req, res); return; } // V96: notification analytics (real data only)
  if (req.method === "GET" && url.startsWith("/api/admin/notifications")) { if (url === "/api/admin/notifications" || url.startsWith("/api/admin/notifications?")) handleAdminNotifList(req, res); else sendJSON(res, 404, { ok: false, error: "Not found." }); return; } // V96: list + detail (?id=)
  if (req.method === "GET" && url.startsWith("/api/notifications/unread-count")) { handleNotifUnreadCount(req, res); return; } // V96: bell badge
  if (req.method === "GET" && url.startsWith("/api/push/status")) { handlePushStatus(req, res); return; } // V99: push status (counts only)
  if (req.method === "GET" && url.startsWith("/api/admin/push-stats")) { handleAdminPushStats(req, res); return; } // V99: admin push stats (counts only)
  if (req.method === "GET" && url === "/api/app-config") { handleAppConfig(req, res); return; } // V97: public app config (boot)
  if (req.method === "GET" && url.startsWith("/api/legal")) { handleGetLegal(req, res); return; } // V97: public legal doc (?type=)
  if (req.method === "GET" && url.startsWith("/api/version")) { handleVersionCheck(req, res); return; } // V97: version check (?v=v97)
  if (req.method === "GET" && url.startsWith("/api/admin/settings-log")) { handleAdminSettingsLog(req, res); return; } // V97: settings activity log
  if (req.method === "GET" && url.startsWith("/api/admin/legal")) { handleAdminLegalGet(req, res); return; } // V97: legal docs + revisions (admin)
  if (req.method === "GET" && (url === "/api/admin/settings" || url.startsWith("/api/admin/settings?"))) { handleAdminSettingsGet(req, res); return; } // V97: full settings (admin)
  if (req.method === "GET" && url.startsWith("/api/notifications")) { handleGetUserNotifications(req, res); return; } // V96: user inbox

  if (req.method !== "GET") {
    res.writeHead(405);
    res.end("Method not allowed");
    return;
  }

  let file = url === "/" ? "/index.html" : url;
  const full = path.join(__dirname, file);
  const resolved = path.resolve(full);
  // Public version: sirf ye files serve hongi. users.json, blocks.json,
  // reports.json, cert.pem, key.pem, server.js aur package.json jaise files
  // kabhi file ki tarah serve nahi hongi, aur folder se bahar koi file nahi:
  const PUBLIC_FILES = new Set(["index.html", "manifest.webmanifest", "sw.js", "icon-180.png", "icon-192.png", "icon-512.png", "favicon.ico"]); // v73: new Chai Live logo favicon
  if (!PUBLIC_FILES.has(path.basename(resolved)) || !resolved.startsWith(__dirname)) {
    res.writeHead(404);
    res.end("Not found");
    return;
  }
  fs.readFile(resolved, (err, data) => {
    if (err) {
      res.writeHead(404);
      res.end("Not found");
      return;
    }
    const type = resolved.endsWith(".html") ? "text/html"
      : resolved.endsWith(".webmanifest") ? "application/manifest+json"
      : resolved.endsWith(".png") ? "image/png"
      : resolved.endsWith(".js") ? "application/javascript"
      : resolved.endsWith(".css") ? "text/css"
      : "application/octet-stream";
    // sw.js par no-cache: taake nayi version phone tak foran pahunche.
    const headers = { "Content-Type": type };
    if (path.basename(resolved) === "sw.js") {
      headers["Cache-Control"] = "no-cache, no-store, must-revalidate";
    }
    res.writeHead(200, headers);
    res.end(data);
  });
}


/* ================= Real-time chat (socket.io) ================= */
// Har room ki aakhri 50 messages server ki memory mein rehti hain.
// Laptop aur phone — jo bhi usi room mein hain — ek doosre ke messages dekhte hain.
// HTTP aur HTTPS — dono par wohi socket.io, is liye laptop (http) aur phone (https)
// ek hi rooms, chat aur signalling mein hote hain.
const httpServer = http.createServer(handleRequest);
const io = new Server();
io.attach(httpServer);
// Local mode mein hi HTTPS server banta hai (self-signed cert ke saath).
// Public hosting par platform khud HTTPS deta hai, is liye wahan cert nahi banta.
let httpsServer = null;
if (!HOST_PORT) {
  const certs = ensureCert();
  httpsServer = https.createServer(certs, handleRequest);
  io.attach(httpsServer);
}
const roomHistory = {};
const MAX_HISTORY = 50;

/* ================= Real live video — WebRTC signalling ================= */
// Video server par save nahi hoti — server sirf signalling messages aage bhejta hai.
// Camera sirf secure context (localhost / HTTPS) mein milti hai:
// HOST laptop se (http://localhost:3000) YA phone se (https://<LAN-IP>:3443) live ja sakta hai.
// Phone plain HTTP par sirf dekh sakta hai; dekhne ke liye camera ki zaroorat nahi hoti.
const liveRooms = {}; // roomId -> { hostId, title, host, cat, cover }

/* ================= v20: Multi-guest live — 1 host + 18 guest seats (V122: 12 se 18) ================= */
// Seats sirf memory mein rehti hain (live rooms ki tarah) — server restart par khatam.
const GUEST_SEATS = 18; // V122: 18 seats — Audio room (pehle 12)
const MULTI_GUEST_SEATS = 8; // V125: Multi-Guest room — 1 Host + 8 Guests = 9 participants (Audio se alag capacity)
const guestSeats = {}; // roomId -> [ {seat, guestId, name, seq} | null x18 ]
const guestSeq = {};   // roomId -> counter (tiles ki order ke liye)
function avatarFor(name){ // v24: user ki profile photo ka URL
  if (!name) return "";
  try {
    const users = loadUsers();
    const key = findUserKey(users, name);
    return (key && users[key].avatar) || "";
  } catch (e) { return ""; }
}
function idForUser(name){ // v53: user ki 9-digit ID (room header mein "ID: ..." dikhane ke liye)
  if (!name) return "";
  try { const users = loadUsers(); const key = findUserKey(users, name); return (key && users[key].id) || ""; } catch (e) { return ""; }
}
function levelForUser(name){ // v53: user ka level (XP se) — room info sheet mein Room level
  if (!name) return 1;
  try { const users = loadUsers(); const key = findUserKey(users, name); return levelFor(key ? users[key].xp : 0); } catch (e) { return 1; }
}
function displayNameFor(name){ // V115: users.json key -> display name (SERVER-SIDE resolve; client-sent displayName kabhi trust nahi — D1). V124: email kabhi wapas nahi — stored displayName khaali ho YA khud email jaisa ho to "User <id>" (legacy accounts jinka displayName khaali hai); key chosen ID ho (email nahi) to key hi theek hai.
  if (!name) return "";
  try {
    const users = loadUsers();
    const key = findUserKey(users, name);
    const id = (key && users[key] && users[key].id) || "";
    if (key && users[key] && typeof users[key].displayName === "string" && users[key].displayName.trim() && !isValidEmail(users[key].displayName.trim())) return users[key].displayName.trim();
    if (isValidEmail(name)) return id ? ("User " + id) : "User";
    return name;
  } catch (e) { return isValidEmail(name) ? "User" : name; }
}
function userIdFor(name){ // V126: sender ka NUMERIC id — DOM (data-name) mein kabhi raw key (email) na aaye; profile lookup findUserKey se id bhi match karta hai
  if (!name) return "";
  try {
    const users = loadUsers();
    const key = findUserKey(users, name);
    return (key && users[key] && users[key].id !== undefined && users[key].id !== null) ? String(users[key].id) : "";
  } catch (e) { return ""; }
}
function seatCount(roomId){ // V125: per-mode capacity — Multi-Guest room mein 8 seats, Audio mein 18 (V122: har mode mein 18 tha — Multi mein bhi 18 dikhte the). NOTE: V120/V121 mein ye function galti se 8 return karta tha — server sirf 8 seats bitha sakta tha, client 12 tiles dikhata tha; V122 mein GUEST_SEATS se joda.
  if (liveRooms[roomId] && liveRooms[roomId].mode === 'multi') return MULTI_GUEST_SEATS;
  return GUEST_SEATS;
}
function seatsFor(roomId){
  if (!guestSeats[roomId]) guestSeats[roomId] = new Array(seatCount(roomId)).fill(null);
  return guestSeats[roomId];
}
function seatsPayload(roomId){
  return seatsFor(roomId).map(function(x){ return x ? { seat: x.seat, guestId: x.guestId, userId: idForUser(x.name), name: x.name, displayName: displayNameFor(x.name), seq: x.seq, avatar: avatarFor(x.name), muted: !!(x.selfMuted || x.hostMuted), hostMuted: !!x.hostMuted, camOff: !!x.camOff, joinedAt: x.joinedAt || 0 } : null; }); // v31: mute state; v65: camera-off state (avatar dikhe); V93: userId — admin panel mein guest ki asal 9-digit ID dikhane ke liye (guestId socket id hai); V114: joinedAt — profile card mein "Time Joined"; V115: displayName — server-side resolve (email key kabhi na dikhe)
}
function broadcastSeats(roomId){
  io.to(roomId).emit("guest seats", { room: roomId, seats: seatsPayload(roomId) });
}
function removeJoinRequest(roomId, guestId){ // v67: pending join request hatayein (approve/reject/leave/disconnect/kick)
  const live = liveRooms[roomId];
  if (!live || !live.joinRequests) return;
  live.joinRequests = live.joinRequests.filter(function(r){ return r.guestId !== guestId; });
}
function freeGuestSeat(roomId, guestId){
  const seats = seatsFor(roomId);
  let changed = false;
  for (let i = 0; i < seats.length; i++) {
    if (seats[i] && seats[i].guestId === guestId) { seats[i] = null; changed = true; }
  }
  if (changed) broadcastSeats(roomId);
  return changed;
}
function clearGuestSeats(roomId){
  delete guestSeats[roomId];
  delete guestSeq[roomId];
}
const socketRoom = {}; // socketId -> roomId (signalling validation ke liye)

function validRoomId(roomId){
  return typeof roomId === "string" && roomId.startsWith("live-"); // v19: real rooms only
}
function isHostOf(sockId, roomId){
  return !!liveRooms[roomId] && liveRooms[roomId].hostId === sockId;
}
function deny(sock, roomId, action){ // v108: privileged action reject — caller ko batayein (security tests + UI toast)
  try { sock.emit("action denied", { room: roomId || "", action: action || "", reason: "Not allowed for your role." }); } catch(e){}
}
function isRoomAdminNameServer(r, name){ // v108: naam se admin check (server-side record — liveRooms[roomId].admins)
  if (!r || !r.admins || !name) return false;
  const n = String(name).toLowerCase();
  return r.admins.some((a) => (a || "").toLowerCase() === n);
}
// v28: PK Battle — do hosts aamne-saamne, gifts se score, 5 minute timer.
const PK_DURATION = 5 * 60 * 1000;
const pkBattles = {}; // pkId -> battle
const pkByRoom = {}; // roomId -> pkId
function pkForRoom(roomId){ const id = pkByRoom[roomId]; return id ? pkBattles[id] : null; }
// ===== V109: PK Battle System (full) + Music System (complete) =====
// PK scoring rule (documented): har REAL gift transaction ka cost = us team ke
// points (rose 10, heart 50, gem 200, crown 500, car 1500, rocket 3000,
// castle 5000, yacht 9999 — catalog price agar badla ho to wahi). Score sirf
// server par /api/gift -> gift token -> socket "gift" path se banta hai;
// client se bheja gaya score kabhi accept nahi hota ("pk score" handler sirf deny karta hai).
const PK_DURATIONS = [60, 180, 300]; // seconds — host 1 / 3 / 5 min chunta hai
const PK_INVITE_TTL = 30000; // pending invitation 30s mein expire
const PK_HISTORY_FILE = path.join(DATA_DIR, "pk-history.json");
const PK_HISTORY_MAX = 200;
function loadPkHistory(){ try { const s = JSON.parse(fs.readFileSync(PK_HISTORY_FILE, "utf8")); return Array.isArray(s) ? s : []; } catch (e) { return []; } }
function savePkHistory(list){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); fs.writeFileSync(PK_HISTORY_FILE, JSON.stringify(list)); return true; } catch (e) { console.error("pk-history.json save nahi hua:", e.message); return false; } }
let pkHistoryCache = loadPkHistory();
// ===== V109: Room stats (Premium Gifts/VIP/Rankings polish) — per-room real records =====
// room-stats.json (naya file; purana data migrate nahi hota, koi record delete nahi hota):
// go-live par banta hai, join par peak viewers, seat par seatJoins, end par endedAt.
// Duration/peak/gift-value/PK-results/guest-participation sab isi + gifts.json +
// pk-history.json se nikalte hain — koi invented number nahi.
const ROOM_STATS_FILE = path.join(DATA_DIR, "room-stats.json");
function loadRoomStats(){ try { const s = JSON.parse(fs.readFileSync(ROOM_STATS_FILE, "utf8")); return (s && typeof s === "object" && !Array.isArray(s)) ? s : {}; } catch (e) { return {}; } }
function saveRoomStats(obj){ try { fs.mkdirSync(DATA_DIR, { recursive: true }); const keys = Object.keys(obj); if (keys.length > 100) { const ended = keys.filter(function(k){ return obj[k] && obj[k].endedAt; }).sort(function(a, b){ return (obj[a].endedAt || 0) - (obj[b].endedAt || 0); }); while (Object.keys(obj).length > 100 && ended.length) delete obj[ended.shift()]; } fs.writeFileSync(ROOM_STATS_FILE, JSON.stringify(obj)); return true; } catch (e) { console.error("room-stats.json save nahi hua:", e.message); return false; } }
let roomStatsCache = loadRoomStats();
function roomStatsInit(roomId, host){ roomStatsCache[roomId] = { room: roomId, host: host || "", startedAt: Date.now(), endedAt: 0, peakViewers: 0, seatJoins: 0, seatJoinNames: [] }; saveRoomStats(roomStatsCache); }
function bumpRoomPeak(roomId){ const st = roomStatsCache[roomId]; if (!st) return; try { const n = roomViewerCount(roomId); if (n > (st.peakViewers || 0)) { st.peakViewers = n; saveRoomStats(roomStatsCache); } } catch (e) {} }
function bumpSeatJoins(roomId, name){ const st = roomStatsCache[roomId]; if (!st) return; st.seatJoins = (st.seatJoins || 0) + 1; if (name) { st.seatJoinNames = st.seatJoinNames || []; if (st.seatJoinNames.indexOf(name) === -1) st.seatJoinNames.push(name); } saveRoomStats(roomStatsCache); }
function handleGetRoomStats(req, res){
  let q = {}; try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const roomId = (q.room || "").trim();
  const host = (q.host || "").trim();
  if (!roomId) return sendJSON(res, 400, { ok: false, error: "Room is required." });
  let st = roomStatsCache[roomId];
  if (!st && liveRooms[roomId]) { st = { room: roomId, host: liveRooms[roomId].host || host, startedAt: liveRooms[roomId].startedAt || Date.now(), endedAt: 0, peakViewers: roomViewerCount(roomId), seatJoins: 0, seatJoinNames: [] }; }
  if (!st) return sendJSON(res, 404, { ok: false, error: "No stats for this room yet." });
  const hostName = host || st.host || "";
  const end = st.endedAt || Date.now();
  const start = st.startedAt || end;
  let giftValue = 0, giftCount = 0;
  giftLogCache.forEach(function(g){ if (!g || !g.to || !hostName || g.to.toLowerCase() !== hostName.toLowerCase()) return; if ((g.time || 0) < start || (g.time || 0) > end) return; giftValue += g.cost || 0; giftCount += 1; });
  const pkList = pkHistoryCache.filter(function(h){ return h && (h.roomA === roomId || h.roomB === roomId); });
  let pkWins = 0, pkLosses = 0, pkDraws = 0;
  pkList.forEach(function(h){ if (!h.winner) { if (h.reason === "live-ended") pkLosses += 1; else pkDraws += 1; } else if (h.winnerName && hostName && h.winnerName.toLowerCase() === hostName.toLowerCase()) pkWins += 1; else pkLosses += 1; });
  sendJSON(res, 200, { ok: true, room: roomId, host: hostName, live: !st.endedAt && !!liveRooms[roomId],
    durationSec: Math.max(0, Math.floor((end - start) / 1000)), startedAt: start, endedAt: st.endedAt || 0,
    peakViewers: st.peakViewers || 0, totalGiftValue: giftValue, giftCount: giftCount,
    pk: { played: pkList.length, wins: pkWins, losses: pkLosses, draws: pkDraws, list: pkList.slice().reverse().slice(0, 10) },
    guests: { seatJoins: st.seatJoins || 0, uniqueGuests: (st.seatJoinNames || []).length, names: (st.seatJoinNames || []).slice(0, 50) } });
}
// V109: In-room gift history — asal transactions (sender + gift + value + time), newest first.
function handleGetGiftHistory(req, res){
  let q = {}; try { q = Object.fromEntries(new URL(req.url, "http://localhost").searchParams.entries()); } catch (e) { q = {}; }
  const host = (q.host || "").trim();
  const roomId = (q.room || "").trim();
  if (!host) return sendJSON(res, 400, { ok: false, error: "Host is required." });
  let limit = parseInt(q.limit || "20", 10); if (isNaN(limit) || limit < 1) limit = 20; if (limit > 50) limit = 50;
  let since = 0;
  if (roomId) { const st = roomStatsCache[roomId]; if (st) since = st.startedAt || 0; else if (liveRooms[roomId]) since = liveRooms[roomId].startedAt || 0; }
  const list = giftLogCache.filter(function(g){ return g && g.to && g.to.toLowerCase() === host.toLowerCase() && (g.time || 0) >= since; }).sort(function(a, b){ return (b.time || 0) - (a.time || 0); }).slice(0, limit).map(function(g){ return Object.assign({}, g, { fromDisplayName: displayNameFor(g.from || ""), toDisplayName: displayNameFor(g.to || "") }); }); // V115: display names — server-side resolve
  const totalValue = list.reduce(function(s, g){ return s + (g.cost || 0); }, 0);
  sendJSON(res, 200, { ok: true, gifts: list, count: list.length, totalValue: totalValue });
}
const pkPending = {}; // inviteId -> {id, kind:'battle'|'rematch', fromRoom, toRoom, fromName, toName, durationSec, rematchOf, createdAt, timer}
const pkLastResult = {}; // roomId -> last "pk result" payload (rematch ke liye, 10 min)
function pkPendingForRoom(roomId){ for (const id of Object.keys(pkPending)) { const p = pkPending[id]; if (p.fromRoom === roomId || p.toRoom === roomId) return p; } return null; }
function clearPkPending(id, reason){
  const p = pkPending[id]; if (!p) return;
  if (p.timer) clearTimeout(p.timer);
  delete pkPending[id];
  if (reason === 'expired') {
    if (liveRooms[p.fromRoom]) io.to(liveRooms[p.fromRoom].hostId).emit("pk invite expired", { inviteId: id, toRoom: p.toRoom });
    if (liveRooms[p.toRoom]) io.to(liveRooms[p.toRoom].hostId).emit("pk invite expired", { inviteId: id, fromRoom: p.fromRoom });
  }
}
function pkStartPayload(pk){ return { pkId: pk.id, roomA: pk.roomA, roomB: pk.roomB, nameA: pk.nameA, nameB: pk.nameB, displayNameA: displayNameFor(pk.nameA), displayNameB: displayNameFor(pk.nameB), hostA: pk.hostA, hostB: pk.hostB, endsAt: pk.endsAt, startedAt: pk.startedAt, durationSec: pk.durationSec, scoreA: pk.scoreA, scoreB: pk.scoreB, rematchOf: pk.rematchOf || null }; } // V115: displayNameA/B — server-side resolve
function createPkBattle(fromRoom, toRoom, durationSec, rematchOf){
  const pkId = 'pk-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const durMs = durationSec * 1000;
  const pk = { id: pkId, roomA: fromRoom, roomB: toRoom, hostA: liveRooms[fromRoom].hostId, hostB: liveRooms[toRoom].hostId, nameA: liveRooms[fromRoom].host, nameB: liveRooms[toRoom].host, scoreA: 0, scoreB: 0, startedAt: Date.now(), endsAt: Date.now() + durMs, durationSec: durationSec, rematchOf: rematchOf || null, scoredTokenIds: [], giftCount: 0, timer: null };
  pk.timer = setTimeout(() => endPk(pkId, 'time'), durMs);
  pkBattles[pkId] = pk;
  pkByRoom[fromRoom] = pkId; pkByRoom[toRoom] = pkId;
  const payload = pkStartPayload(pk);
  io.to(fromRoom).emit("pk start", payload);
  io.to(toRoom).emit("pk start", payload);
  broadcastLiveList();
  return pk;
}
// ---- V109 Music: state-sync, NOT audio streaming ----
// Host jo track bajata hai, server uska state (track + startedAt + playing)
// room ke sab members ko broadcast karta hai; har guest ka client WOHI
// authorized track apne device par bajata hai. Audio stream nahi hota.
// Library = SoundHelix ke public sample tracks (demo/testing ke liye diye gaye).
const MUSIC_LIBRARY = [
  { id: "sh1", name: "SoundHelix Song 1", artist: "SoundHelix", category: "Chill", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-1.mp3" },
  { id: "sh2", name: "SoundHelix Song 2", artist: "SoundHelix", category: "Beat", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-2.mp3" },
  { id: "sh3", name: "SoundHelix Song 3", artist: "SoundHelix", category: "Groove", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-3.mp3" },
  { id: "sh4", name: "SoundHelix Song 4", artist: "SoundHelix", category: "Chill", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-4.mp3" },
  { id: "sh5", name: "SoundHelix Song 5", artist: "SoundHelix", category: "Beat", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-5.mp3" },
  { id: "sh6", name: "SoundHelix Song 6", artist: "SoundHelix", category: "Groove", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-6.mp3" },
  { id: "sh7", name: "SoundHelix Song 7", artist: "SoundHelix", category: "Chill", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-7.mp3" },
  { id: "sh8", name: "SoundHelix Song 8", artist: "SoundHelix", category: "Beat", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-8.mp3" },
  { id: "sh9", name: "SoundHelix Song 9", artist: "SoundHelix", category: "Groove", url: "https://www.soundhelix.com/examples/mp3/SoundHelix-Song-9.mp3" }
];
const MUSIC_CATEGORIES = ["Chill", "Beat", "Groove"];
const MUSIC_DIR = path.join(DATA_DIR, "music");
const MUSIC_MAX_BYTES = 12 * 1024 * 1024; // 12MB per uploaded track
const roomMusic = {}; // roomId -> {trackId, name, artist, category, url, source, playing, startedAt, positionMs, volume}
const roomMusicUploads = {}; // roomId -> [{id, name, artist, category, url, source:'upload'}]
function musicQueueFor(roomId){ return MUSIC_LIBRARY.concat(roomMusicUploads[roomId] || []); }
function musicTrackById(roomId, trackId){
  const q = musicQueueFor(roomId);
  for (const t of q) if (t.id === trackId) return t;
  return null;
}
function musicStatePayload(roomId){
  const m = roomMusic[roomId]; if (!m) return null;
  return { room: roomId, trackId: m.trackId, name: m.name, artist: m.artist, category: m.category, url: m.url, source: m.source, playing: !!m.playing, startedAt: m.startedAt || 0, positionMs: m.positionMs || 0, volume: (typeof m.volume === "number" ? m.volume : 80) };
}
function broadcastMusicState(roomId){ const p = musicStatePayload(roomId); if (p) io.to(roomId).emit("music state", p); }
function musicPlayTrack(roomId, track){
  const prev = roomMusic[roomId];
  roomMusic[roomId] = { trackId: track.id, name: track.name, artist: track.artist || "", category: track.category || "", url: track.url, source: track.source || "library", playing: true, startedAt: Date.now(), positionMs: 0, volume: (prev && typeof prev.volume === "number") ? prev.volume : 80 };
  broadcastMusicState(roomId);
}
function isRealAudio(buf){ // V109: image rule (V100 isRealImage) jaisa — sirf magic bytes se asal audio pehchanein
  if (!buf || !Buffer.isBuffer(buf) || buf.length < 12) return null;
  if (buf[0] === 0x49 && buf[1] === 0x44 && buf[2] === 0x33) return "mp3"; // ID3
  if (buf[0] === 0xFF && (buf[1] & 0xE0) === 0xE0) return "mp3"; // MPEG frame sync
  if (buf[0] === 0x52 && buf[1] === 0x49 && buf[2] === 0x46 && buf[3] === 0x46 && buf[8] === 0x57 && buf[9] === 0x41 && buf[10] === 0x56 && buf[11] === 0x45) return "wav"; // RIFF....WAVE
  if (buf[0] === 0x4F && buf[1] === 0x67 && buf[2] === 0x67 && buf[3] === 0x53) return "ogg"; // OggS
  if (buf[0] === 0x66 && buf[1] === 0x4C && buf[2] === 0x61 && buf[3] === 0x43) return "flac"; // fLaC
  if (buf[4] === 0x66 && buf[5] === 0x74 && buf[6] === 0x79 && buf[7] === 0x70) return "m4a"; // ....ftyp (MP4/M4A)
  return null;
}
function endPk(pkId, reason, forfeitRoomId){
  const pk = pkBattles[pkId]; if (!pk) return;
  if (pk.timer) clearTimeout(pk.timer);
  delete pkBattles[pkId];
  delete pkByRoom[pk.roomA]; delete pkByRoom[pk.roomB];
  let winner = null;
  if (forfeitRoomId) winner = forfeitRoomId === pk.roomA ? 'B' : 'A';
  else if (pk.scoreA !== pk.scoreB) winner = pk.scoreA > pk.scoreB ? 'A' : 'B';
  const endedAt = Date.now();
  const payload = { pkId: pkId, winner: winner, winnerRoom: winner ? (winner === 'A' ? pk.roomA : pk.roomB) : null, winnerName: winner ? (winner === 'A' ? pk.nameA : pk.nameB) : null, winnerDisplayName: winner ? displayNameFor(winner === 'A' ? pk.nameA : pk.nameB) : null, scoreA: pk.scoreA, scoreB: pk.scoreB, nameA: pk.nameA, nameB: pk.nameB, displayNameA: displayNameFor(pk.nameA), displayNameB: displayNameFor(pk.nameB), roomA: pk.roomA, roomB: pk.roomB, reason: reason || 'time', durationSec: pk.durationSec, startedAt: pk.startedAt, endedAt: endedAt, rematchOf: pk.rematchOf || null, draw: !winner && !forfeitRoomId }; // V115: display names — server-side resolve
  io.to(pk.roomA).emit("pk result", payload);
  io.to(pk.roomB).emit("pk result", payload);
  // V109: PK history record (server-side) + rematch ke liye last result yaad rakhein
  const rec = { pkId: pkId, roomA: pk.roomA, roomB: pk.roomB, nameA: pk.nameA, nameB: pk.nameB, displayNameA: displayNameFor(pk.nameA), displayNameB: displayNameFor(pk.nameB), scoreA: pk.scoreA, scoreB: pk.scoreB, winner: winner, winnerName: payload.winnerName, winnerDisplayName: payload.winnerDisplayName, durationSec: pk.durationSec, startedAt: pk.startedAt, endedAt: endedAt, reason: payload.reason, rematchOf: pk.rematchOf || null }; // V115: display names — server-side resolve
  pkHistoryCache.push(rec);
  if (pkHistoryCache.length > PK_HISTORY_MAX) pkHistoryCache.splice(0, pkHistoryCache.length - PK_HISTORY_MAX);
  savePkHistory(pkHistoryCache);
  pkLastResult[pk.roomA] = Object.assign({ opponentRoom: pk.roomB }, payload);
  pkLastResult[pk.roomB] = Object.assign({ opponentRoom: pk.roomA }, payload);
  setTimeout(() => { if (pkLastResult[pk.roomA] && pkLastResult[pk.roomA].pkId === pkId) delete pkLastResult[pk.roomA]; if (pkLastResult[pk.roomB] && pkLastResult[pk.roomB].pkId === pkId) delete pkLastResult[pk.roomB]; }, 10 * 60 * 1000);
  broadcastLiveList();
}
function endLiveRoom(roomId){
  if (!liveRooms[roomId]) return;
  if (roomStatsCache[roomId] && !roomStatsCache[roomId].endedAt) { roomStatsCache[roomId].endedAt = Date.now(); saveRoomStats(roomStatsCache); } // V109: live khatam — duration ke liye end time save (record rehta hai, stats baad mein bhi milte hain)
  const pk = pkForRoom(roomId);
  if (pk) endPk(pk.id, 'live-ended', roomId); // live khatam — doosra host jeetta hai
  delete liveRooms[roomId];
  delete roomMusic[roomId]; delete roomMusicUploads[roomId]; // V109: room khatam — music state bhi khatam
  clearGuestSeats(roomId);
  delete roomHistory[roomId]; // v37: purani live ki chat history mita dein — nayi live mein purani lines na aayein
  for (const [, s] of io.sockets.sockets) { if (s.rooms.has(roomId)) s.leave(roomId); } // v37: purane viewers room se niklein — nayi live mein count 0 se shuru, naam bhi dobara register hon
  io.emit("live ended", { room: roomId });
}

/* ================= v8: Report/Block enforcement (server-side) ================= */
// Har socket ka username sock.data.userName mein rehta hai — client "identify"
// event se bhejta hai.
// Live list / live started: wo room chhupayein jahan viewer ne host ko block
// kiya ho YA host ne viewer ko block kiya ho. Chat: har viewer ko alag se
// bhejein — jis ne sender ko block kiya hai use message nahi milta.
function roomHiddenFor(viewerName, hostName){
  if (!viewerName || !hostName) return false;
  return hasBlocked(viewerName, hostName) || hasBlocked(hostName, viewerName);
}

function roomViewerCount(roomId){ // v45: sirf naam wale viewers ginain — eye aur "Viewers in your live" list hamesha barabar
  const live = liveRooms[roomId]; if (!live) return 0;
  let n = 0;
  for (const [, s] of io.sockets.sockets) {
    if (s.rooms.has(roomId) && s.id !== live.hostId && s.data && s.data.userName) n++;
  }
  return n;
}
function viewersListFor(roomId){ // V93: viewers list — broadcastViewers aur admin live-rooms dono use karte hain
  var list = [];
  if (!liveRooms[roomId]) return list;
  var users = loadUsers(); // v49: Bigo-style tray — avatar + level + XP bhi bhejein
  for (const [, s] of io.sockets.sockets) {
    if (s.rooms.has(roomId) && s.id !== liveRooms[roomId].hostId) {
      var nm = (s.data && s.data.userName) || "";
      if (nm) {
        var key = findUserKey(users, nm);
        var xp = (key && users[key].xp) || 0;
        var av = (key && users[key].avatar) || "";
        list.push({ id: s.id, name: nm, displayName: displayNameFor(nm), avatar: av, level: levelFor(xp), xp: xp });
      }
    }
  }
  return list;
}
function broadcastViewers(roomId){ // v29
  if (!liveRooms[roomId]) return;
  var list = viewersListFor(roomId); // v44: viewers ke naam bhi — host ki "Viewers in your live" list khud theek ho jaye
  io.to(roomId).emit("viewers", { room: roomId, count: roomViewerCount(roomId), viewers: list });
}
function isRoomAdmin(sock, roomId){ // v32: room admin — host ne banaya ho
  const r = liveRooms[roomId]; if (!r || !r.admins) return false;
  const n = ((sock.data && sock.data.userName) || "").toLowerCase();
  return !!n && r.admins.some((a) => (a || "").toLowerCase() === n);
}
function kickFromRoom(roomId, name){ // v34: Bigo jaisa — kick hua banda is live mein dobara nahi aa sakta
  const r = liveRooms[roomId]; if (!r || !name) return;
  r.kicked = r.kicked || [];
  const k = (name || "").toLowerCase();
  if (k && !r.kicked.includes(k)) r.kicked.push(k);
}
function isKickedFromRoom(roomId, name){
  const r = liveRooms[roomId]; if (!r || !r.kicked || !name) return false;
  return r.kicked.includes((name || "").toLowerCase());
}
function broadcastLiveList(){ // v32: Home cards update karein (room DP badli ho to)
  for (const [, x] of io.sockets.sockets) {
    const vn = (x.data && x.data.userName) || "";
    x.emit("live list", liveListFor(vn));
  }
}
function liveListFor(viewerName){
  return Object.keys(liveRooms)
    .filter((rid) => !roomHiddenFor(viewerName, liveRooms[rid].host))
    .map((rid) => {
      const base = Object.assign({ room: rid, hostAvatar: avatarFor(liveRooms[rid].host), hostIdNum: idForUser(liveRooms[rid].host), hostLevel: levelForUser(liveRooms[rid].host), hostDisplayName: displayNameFor(liveRooms[rid].host), viewers: roomViewerCount(rid) }, liveRooms[rid]); // v29: asli viewer count; V115: hostDisplayName — Home cards mein email key kabhi na dikhe
      base.boosted = (liveRooms[rid].boostedUntil || 0) > Date.now(); // v57: Boost — Home feed mein ooper
      const pk = pkForRoom(rid); // v28: PK chal rahi ho to late joiner ko bhi pata chale
      if (pk) {
        const isA = pk.roomA === rid;
        base.pk = { id: pk.id, roomA: pk.roomA, roomB: pk.roomB, nameA: pk.nameA, nameB: pk.nameB, displayNameA: displayNameFor(pk.nameA), displayNameB: displayNameFor(pk.nameB), opponentRoom: isA ? pk.roomB : pk.roomA, opponentName: isA ? pk.nameB : pk.nameA, opponentDisplayName: isA ? displayNameFor(pk.nameB) : displayNameFor(pk.nameA), endsAt: pk.endsAt, scoreA: pk.scoreA, scoreB: pk.scoreB };
      }
      return base;
    })
    .sort((a, b) => (b.boosted ? 1 : 0) - (a.boosted ? 1 : 0)); // v57: Boosted room pehle (stable sort — baaki ka order waisa hi)
}

function emitChatToRoom(roomId, msg, skipHistory){
  if (msg && !msg.displayName) msg.displayName = msg.name === "System" ? "System" : displayNameFor(msg.name); // V115: displayName server-side resolve (client-sent displayName kabhi trust nahi)
  // V120: system messages (welcome, seat-sat, level-up, boost, announce) bhi history mein daalo — warna
  // der se join karne wala unhein kabhi nahi dekhta (guest2 ko "Welcome, guestv1!" nahi milta tha).
  // Live chat messages pehle se history mein hain (chat handler push karta hai) — skipHistory se double-push roko.
  if (!skipHistory && msg && msg.text) {
    if (!roomHistory[roomId]) roomHistory[roomId] = [];
    roomHistory[roomId].push({ room: roomId, name: msg.name, displayName: msg.displayName, text: msg.text, time: Date.now() });
    if (roomHistory[roomId].length > MAX_HISTORY) roomHistory[roomId] = roomHistory[roomId].slice(-MAX_HISTORY);
  }
  for (const [, s] of io.sockets.sockets) {
    if (!s.rooms.has(roomId)) continue;
    const viewer = (s.data && s.data.userName) || "";
    if (viewer && hasBlocked(viewer, msg.name)) continue;
    s.emit("chat message", msg);
  }
}

// v55: Room Level + Room EXP — har live Lv.1 (0 EXP) se shuru; activity se EXP bharta hai;
// har 100 EXP par 1 level up. Level up par room mein sab ko bataya jata hai.
function roomLevelFor(exp){ return Math.floor((exp || 0) / 100) + 1; }
function addRoomExp(roomId, amount){
  const live = liveRooms[roomId];
  if (!live || !amount) return;
  const oldLevel = live.roomLevel || 1;
  live.roomExp = (live.roomExp || 0) + amount;
  const newLevel = roomLevelFor(live.roomExp);
  live.roomLevel = newLevel;
  if (newLevel > oldLevel) {
    io.to(roomId).emit("room level", { room: roomId, roomLevel: newLevel, roomExp: live.roomExp });
    emitChatToRoom(roomId, { name: "System", text: "🎉 Room level up! Lv." + newLevel });
    broadcastLiveList();
  }
}
// v55: har 1 minute live rehne par +2 Room EXP (har live room ko)
setInterval(() => { for (const rid of Object.keys(liveRooms)) addRoomExp(rid, 2); }, 60000);
// V96: scheduled notifications — har 60s due campaigns bhejein (claim pehle, phir deliver).
setInterval(processDueNotifications, 60000);

// v12: Gift room ke sab viewers ko — jis ne sender ko block kiya hai use nahi.
function emitGiftToRoom(roomId, gift){
  for (const [, s] of io.sockets.sockets) {
    if (!s.rooms.has(roomId)) continue;
    const viewer = (s.data && s.data.userName) || "";
    if (viewer && hasBlocked(viewer, gift.from)) continue;
    s.emit("gift", gift);
  }
}

function emitLiveStarted(info){
  for (const [, s] of io.sockets.sockets) {
    const viewer = (s.data && s.data.userName) || "";
    if (roomHiddenFor(viewer, info.host)) continue;
    s.emit("live started", info);
  }
}

function roomModLog(roomId, action, by, target, details){ // V109: per-room moderator actions history (mute/unmute/kick/block + speak accept/reject) — in-memory, cap 100; global moderation.json mein bhi
  if (!roomId) return;
  roomModHistory[roomId] = roomModHistory[roomId] || [];
  roomModHistory[roomId].push({ action: action, by: by || "", target: target || "", time: new Date().toISOString(), details: details && typeof details === "object" ? details : {} });
  if (roomModHistory[roomId].length > 100) roomModHistory[roomId] = roomModHistory[roomId].slice(-100);
  try { logModeration(action, by, target, "user", "", Object.assign({ room: roomId }, details || {})); } catch (e) {}
}
const roomModHistory = {}; // V109: roomId -> [{action, by, target, time, details}]
function broadcastSpeakQueue(roomId){ // V109: raise-hand queue — host + admins ko (room ke sab ko bhejte hain, client host/admin hi dikhata hai)
  const live = liveRooms[roomId]; if (!live) return;
  io.to(roomId).emit("speak queue", { room: roomId, queue: (live.speakQueue || []).map(function(q){ return { guestId: q.guestId, name: q.name, displayName: displayNameFor(q.name), time: q.time }; }) }); // V115: displayName — server-side resolve
}
function pollCounts(poll){ // V109: poll ke option-wise vote counts
  const counts = (poll.options || []).map(function(){ return 0; });
  Object.keys(poll.votes || {}).forEach(function(k){ const v = poll.votes[k]; if (typeof v === "number" && v >= 0 && v < counts.length) counts[v]++; });
  return counts;
}
// V109: Truth or Dare prompts (built-in list — server se aate hain, client kabhi apna prompt nahi bhej sakta)
const TOD_PROMPTS = {
  truth: ["Apni zindagi ka sab se sharmnaak lamha batao.", "Kis cheez se sab se zyada darte ho — aur kyun?", "Aakhri baar kab jhoot bola tha, aur kis se?", "Agar ek din ke liye koi aur ban sakte to kaun bante?", "Apna sab se bada sapna batao jo abhi tak poora nahi hua.", "Kis dost ki baat ne tumhe sab se zyada dukh diya?"],
  dare: ["Apni pasandeeda gaane ki ek line gaakar sunao.", "Bina haath hilaye 10 second tak naacho.", "Apne best friend ki mimicry karke dikhao.", "Room mein sab ko ek tareef do — har ek ko alag.", "Aankhein band karke apna favourite dialogue bolo.", "Apni sab se funny selfie wali shakal banakar dikhao."]
};
// V109: Quiz question bank (correct answer sirf server par — client ko kabhi nahi bheja jata)
const QUIZ_BANK = [
  { q: "Pakistan ka qaumi khel kaunsa hai?", options: ["Cricket", "Hockey", "Football", "Squash"], correct: 1 },
  { q: "Chai mein doodh ke ilawa kya zaroori hai?", options: ["Cheeni", "Patti", "Pani", "Elaichi"], correct: 1 },
  { q: "Duniya ka sab se bara samundar kaunsa hai?", options: ["Atlantic", "Indian", "Pacific", "Arctic"], correct: 2 },
  { q: "2 + 3 × 4 ka jawab kya hai?", options: ["20", "14", "24", "10"], correct: 1 },
  { q: "Lahore ka mashhoor khana kaunsa hai?", options: ["Biryani", "Nihari", "Karahi", "Paye"], correct: 1 }
];

io.on("connection", (sock) => {
  let joinedRoom = null;

  // Naye connect hone wale ko pehle se live rooms ki list (Home feed ke liye)
  sock.emit("live list", Object.keys(liveRooms).map((rid) => Object.assign({ room: rid, pk: !!pkForRoom(rid) }, liveRooms[rid]))); // V109: pk flag — PK mein busy room challenge list mein "In PK" dikhe

  // v8: client apna logged-in naam batata hai — is se block filtering hoti hai.
  // Identify aate hi filtered live list dobara bhejein (blocked hosts chhup jayein).
  sock.on("identify", (name) => {
    const n = cleanName(name);
    if (!n) return;
    sock.data.userName = n;
    sock.emit("live list", liveListFor(n));
  });

  sock.on("join room", (roomId) => {
    if (typeof roomId !== "string") return;
    if (!roomId.startsWith("live-")) return; // v19: real rooms only
    if (!featureOn("liveStreaming")) { sock.emit("blocked", { room: roomId, message: "Live streaming is turned off by the admin." }); return; } // V97
    { const _jn = (sock.data && sock.data.userName) || ""; if (maintenanceActive() && _jn.toLowerCase() !== APP_OWNER) { sock.emit("blocked", { room: roomId, message: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance." }); return; } } // V97: maintenance — naye joins band, owner kabhi band nahi
    // v8: live room mein join nahi — agar host ne joiner ko block kiya ho
    // ya joiner ne host ko block kiya ho.
    const live = liveRooms[roomId];
    if (live) {
      const joiner = (sock.data && sock.data.userName) || "";
      if (joiner && roomHiddenFor(joiner, live.host)) {
        sock.emit("blocked", { room: roomId, message: "You can't join this live — you are blocked." });
        return;
      }
      if (joiner && isKickedFromRoom(roomId, joiner)) { // v34: kick hua — is live mein wapas nahi
        sock.emit("blocked", { room: roomId, message: "You were kicked from this live." });
        return;
      }
    }
    if (joinedRoom) sock.leave(joinedRoom);
    joinedRoom = roomId;
    sock.join(roomId);
    socketRoom[sock.id] = roomId;
    sock.emit("chat history", (roomHistory[roomId] || []).slice(-MAX_HISTORY));
    if (liveRooms[roomId]) {
      broadcastViewers(roomId); // v29: naya viewer aaya — count update
      bumpRoomPeak(roomId); // V109: peak viewers — har join par max update (room stats)
      // V109: VIP entry — active VIP room mein aaye to sab ko effect + announcement.
      // Status server-side users.json se check hota hai (client ka claim nahi).
      { const _jn2 = (sock.data && sock.data.userName) || ""; if (_jn2 && sock.id !== liveRooms[roomId].hostId) { try { const _us = loadUsers(); const _k = findUserKey(_us, _jn2); if (_k) { const _vs = vipStatus(_us[_k]); if (_vs.status === "active") io.to(roomId).emit("vip entry", { room: roomId, name: _jn2, displayName: displayNameFor(_jn2), planName: _vs.planName || "VIP" }); } } catch (e) {} } } // V115: displayName — server-side resolve
      // v55: naya viewer aaya — Room EXP +10 (host ko nahi; ek socket ek room mein ek dafa)
      if (liveRooms[roomId] && sock.id !== liveRooms[roomId].hostId) {
        if (!sock.data.expRooms) sock.data.expRooms = new Set();
        if (!sock.data.expRooms.has(roomId)) { sock.data.expRooms.add(roomId); addRoomExp(roomId, 10); }
      }
      sock.emit("live started", Object.assign({ room: roomId, hostAvatar: avatarFor(liveRooms[roomId].host), hostDisplayName: displayNameFor(liveRooms[roomId].host), hostIdNum: idForUser(liveRooms[roomId].host) }, liveRooms[roomId])); // v34; V115: hostDisplayName — email key kabhi na dikhe; hostIdNum — guest ki room-info ID row mein email key kabhi na dikhe
      sock.emit("guest seats", { room: roomId, seats: seatsPayload(roomId) }); // v20
      sock.emit("room admins", { room: roomId, admins: liveRooms[roomId].admins || [], adminDisplayNames: (liveRooms[roomId].admins || []).map(displayNameFor) }); // v32; V115: adminDisplayNames — server-side resolve
      if ((sock.id === liveRooms[roomId].hostId || isRoomAdmin(sock, roomId)) && (liveRooms[roomId].joinRequests || []).length) sock.emit("guest requests", { room: roomId, requests: liveRooms[roomId].joinRequests }); // v67: host wapas aaya to pending join requests dobara dikhein; V114: admin ko bhi (sirf dekhne ke liye — approve host-only hai)
      const _pkLate = pkForRoom(roomId); if (_pkLate) sock.emit("pk start", pkStartPayload(_pkLate)); // V109: late joiner ko chalti PK dikhe
      const _msLate = musicStatePayload(roomId); if (_msLate) sock.emit("music state", _msLate); // V109: late joiner ko chalti music state mile
      // V109: late joiner — speak queue (host/admin), room rules, slow mode, chalti games
      const _v109 = liveRooms[roomId];
      if (_v109) {
        if (sock.id === _v109.hostId || isRoomAdmin(sock, roomId)) sock.emit("speak queue", { room: roomId, queue: (_v109.speakQueue || []).map(function(q){ return { guestId: q.guestId, name: q.name, displayName: displayNameFor(q.name), time: q.time }; }) }); // V115: displayName — server-side resolve
        if (_v109.roomRules) sock.emit("room rules", { room: roomId, rules: _v109.roomRules });
        if (typeof _v109.slowMode === "number") sock.emit("slow mode", { room: roomId, seconds: _v109.slowMode });
        const _g = _v109.games || {};
        if (_g.tod) sock.emit("game tod", { room: roomId, tod: _g.tod });
        if (_g.quiz) sock.emit("quiz start", { room: roomId, id: _g.quiz.id, question: _g.quiz.question, options: _g.quiz.options });
        if (_g.poll) sock.emit(_g.poll.status === "open" ? "poll start" : "poll result", { room: roomId, id: _g.poll.id, question: _g.poll.question, options: _g.poll.options, counts: pollCounts(_g.poll), total: Object.keys(_g.poll.votes || {}).length });
      }
    }
  });

  sock.on("leave room", (roomId) => {
    if (joinedRoom === roomId) {
      removeJoinRequest(roomId, sock.id); // v67: room chhora — pending request bhi khatam
      freeGuestSeat(roomId, sock.id); // v20: guest tha to seat khaali karein
      sock.leave(roomId);
      joinedRoom = null;
      delete socketRoom[sock.id];
      if (liveRooms[roomId] && liveRooms[roomId].hostId === sock.id) {
        endLiveRoom(roomId);
      } else if (liveRooms[roomId]) {
        io.to(liveRooms[roomId].hostId).emit("watcher left", { watcherId: sock.id, room: roomId });
        broadcastViewers(roomId); // v29: viewer gaya — count update
      }
    }
  });

  sock.on("chat message", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const name = typeof data.name === "string" ? data.name.trim().slice(0, 30) : "";
    const text = typeof data.text === "string" ? data.text.trim() : "";
    if (!roomId || roomId !== joinedRoom) return; // sirf apne room mein bhej sakta hai
    if (!sock.rooms.has(roomId)) return; // v8: room se nikaale gaye (block) to message nahi
    if (!name || !text || text.length > 200) return;
    if (!featureOn("publicChat")) { sock.emit("blocked", { room: roomId, message: "Public chat is turned off by the admin." }); return; } // V97
    // v73: chat band ho to sirf host likh sakta hai (announcements ke liye).
    const _live = liveRooms[roomId];
    if (_live && _live.chatOn === false && !(_live.hostId === sock.id || (_live.host && _live.host.toLowerCase() === name.toLowerCase()))) return;
    // V109: Slow mode — host/admin ke ilawa har viewer ko delay; tez message server reject kare (toast ke saath)
    if (_live && _live.slowMode > 0 && !(_live.hostId === sock.id || isRoomAdmin(sock, roomId))) {
      _live.lastChatAt = _live.lastChatAt || {};
      const _last = _live.lastChatAt[sock.id] || 0;
      const _elapsed = Date.now() - _last;
      if (_elapsed < _live.slowMode * 1000) { sock.emit("chat slow mode", { room: roomId, waitSec: Math.ceil((_live.slowMode * 1000 - _elapsed) / 1000) }); return; }
      _live.lastChatAt[sock.id] = Date.now();
    }
    const msg = { room: roomId, name: name, displayName: displayNameFor((sock.data && sock.data.userName) || name), userId: userIdFor((sock.data && sock.data.userName) || name), text: text, time: Date.now() }; // V115: displayName server-side resolve (client-sent displayName kabhi trust nahi); V126: userId bhi — client data-name mein yahi id dikhaye, email kabhi DOM mein na aaye
    addRoomExp(roomId, 5); // v55: chat message — Room EXP +5
    if (!roomHistory[roomId]) roomHistory[roomId] = [];
    roomHistory[roomId].push(msg);
    if (roomHistory[roomId].length > MAX_HISTORY) roomHistory[roomId] = roomHistory[roomId].slice(-MAX_HISTORY);
    // v8: chat karne wale ka naam yaad rakhein (demo rooms ka fallback),
    // aur message sirf un viewers ko bhejein jinhon ne sender ko block nahi kiya.
    if (!sock.data.userName) sock.data.userName = name;
    emitChatToRoom(roomId, msg, true); // V120: live chat pehle se history mein hai — skipHistory
  });

  // v12: Gift broadcast — sirf tab jab /api/gift se payment ho chuki ho
  // (token milna zaroori hai). Bina token ke gift room mein nahi dikhega.
  sock.on("gift", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const from = cleanName(data.from);
    const to = cleanName(data.to);
    const gift = typeof data.gift === "string" ? data.gift.trim() : "";
    if (!roomId || roomId !== joinedRoom) return;
    if (!from || !to || !Object.prototype.hasOwnProperty.call(GIFTS, gift)) return;
    const me = (sock.data && sock.data.userName) || "";
    if (!me || me.toLowerCase() !== from.toLowerCase()) return;
    const now = Date.now();
    const ti = giftTokens.findIndex((t) => t.from.toLowerCase() === from.toLowerCase() && t.to.toLowerCase() === to.toLowerCase() && t.gift === gift && now - t.time < 60000);
    if (ti === -1) return;
    const tok = giftTokens.splice(ti, 1)[0];
    emitGiftToRoom(roomId, { room: roomId, from: from, to: to, fromDisplayName: displayNameFor(from), toDisplayName: displayNameFor(to), gift: gift, cost: tok.cost, time: now }); // V115: display names server-side resolve
    addRoomExp(roomId, tok.cost); // v55: gift — Room EXP +gift price
    const pk = pkForRoom(roomId); // v28: PK mein gift = score (V109: sirf REAL gift token; duplicate token dobara count nahi)
    if (pk) {
      if (tok.id && pk.scoredTokenIds.indexOf(tok.id) !== -1) return; // duplicate-score prevention (defense in depth — token waise bhi ek dafa consume hota hai)
      if (tok.id) { pk.scoredTokenIds.push(tok.id); if (pk.scoredTokenIds.length > 500) pk.scoredTokenIds.splice(0, pk.scoredTokenIds.length - 500); }
      if (roomId === pk.roomA) pk.scoreA += tok.cost; else pk.scoreB += tok.cost;
      pk.giftCount = (pk.giftCount || 0) + 1;
      const sp = { pkId: pk.id, scoreA: pk.scoreA, scoreB: pk.scoreB, lastGift: { from: from, to: to, fromDisplayName: displayNameFor(from), toDisplayName: displayNameFor(to), gift: gift, cost: tok.cost } }; // V115: display names server-side resolve
      io.to(pk.roomA).emit("pk score", sp);
      io.to(pk.roomB).emit("pk score", sp);
    }
  });

    sock.on("like", (data) => { // v55: like dabane par Room EXP +1 (500ms rate limit — spam rokne ke liye); v70: count badha kar sab ko bhejo (dabane wale ke siwa — usko apne hearts/count foran dikhte hain)
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!roomId || roomId !== joinedRoom || !liveRooms[roomId]) return;
    const now = Date.now();
    if (sock.data.lastLikeAt && now - sock.data.lastLikeAt < 500) return;
    sock.data.lastLikeAt = now;
    liveRooms[roomId].likes = (liveRooms[roomId].likes || 0) + 1;
    sock.to(roomId).emit("like count", { room: roomId, likes: liveRooms[roomId].likes });
    bumpLikesReceived(liveRooms[roomId].host); // v73: host ke total likes (profile stats)
    addRoomExp(roomId, 1);
  });

// ---- WebRTC signalling: sirf usi room ke andar, host <-> watcher ----
  sock.on("go live", (data) => {
    if (!data || typeof data !== "object") return;
    if (!featureOn("liveStreaming")) { sock.emit("blocked", { room: (data && data.room) || "", message: "Live streaming is turned off by the admin." }); return; } // V97
    { const _hn = typeof data.host === "string" ? data.host : ""; if (maintenanceActive() && _hn.toLowerCase() !== APP_OWNER) { sock.emit("blocked", { room: (data && data.room) || "", message: (appSettingsCache.maintenance && appSettingsCache.maintenance.message) || "Chai Live is under maintenance." }); return; } } // V97: maintenance — naya go-live band, owner kabhi band nahi
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!roomId.startsWith("live-") || roomId !== joinedRoom) return;
    const title = typeof data.title === "string" ? data.title.slice(0, 60) : "Live";
    const host = typeof data.host === "string" ? data.host.slice(0, 30) : "Host";
    const cat = typeof data.cat === "string" ? data.cat.slice(0, 20) : "Chat";
    const rawCover = typeof data.cover === "string" ? data.cover : "singer"; // v32: gallery DP (data URL) ya built-in cover
    const cover = (rawCover.startsWith("data:image/") && rawCover.length <= 200000) ? rawCover : (rawCover.length <= 30 ? rawCover : "singer");
    liveRooms[roomId] = { hostId: sock.id, title: title, host: host, cat: cat, cover: cover, theme: (typeof data.theme === "string" && data.theme.length <= 20) ? data.theme.slice(0, 20) : cover, multiGuest: data.multiGuest !== false, mode: typeof data.mode === "string" ? data.mode.slice(0, 10) : "video", tag: "", cameraOn: true, roomExp: 0, roomLevel: 1, boostedUntil: 0, startedAt: Date.now(), roomMode: (data.roomMode === "invite" || data.roomMode === "invitation") ? "invitation" : "open", speakFree: data.speakFree !== false, chatOn: data.chatOn !== false, joinRequests: [], likes: 0, roomRules: "", slowMode: 0, lastChatAt: {}, speakQueue: [], games: { tod: null, quiz: null, poll: null, quizScores: {}, quizRound: 0 } }; // V109: roomRules/slowMode/speakQueue/games — per-room state // v23, v26 theme; v55: Room Level Lv.1 se shuru; v57: Boost; v66: startedAt — Gifts sent "Live" filter ke liye; v67: roomMode/speakFree/joinRequests — Settings (Open/Invitation + Guests can speak freely); v70: likes — guest ke likes ka count, host ko dikhe; v73: Go Live setup se roomMode/speakFree/chatOn; v107: "invite" (Go Live tab) ko "invitation" mein normalize karein — warna guest-request gate (4522, "invitation" check) kabhi nahi chalta aur Invitation room mein guest seedha seat par baith jata hai
    roomStatsInit(roomId, host); // V109: room stats record shuru (duration/peak/seat joins)
    if (!sock.data.userName) sock.data.userName = host;
    emitLiveStarted(Object.assign({ room: roomId, hostAvatar: avatarFor(host), hostDisplayName: displayNameFor(host), hostIdNum: idForUser(host) }, liveRooms[roomId])); // v34: guest ko host ki photo dikhe; V115: hostDisplayName — email key kabhi na dikhe; hostIdNum — guest ki room-info ID row mein email key kabhi na dikhe
    io.to(roomId).emit("guest seats", { room: roomId, seats: seatsPayload(roomId) }); // v66: go-live par host ko seats bhej dein — warna host ka roomSeats khaali rehta (join room, go live se PEHLE aata hai) aur seat invite "No empty seat" kehta
  });

  sock.on("end live", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "end live"); return; }
    endLiveRoom(roomId);
  });
  sock.on("room cover", (data) => { // v32: host room DP badle (gallery se) — sab ko dikhe + Home card update
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId) || !liveRooms[roomId]) { if (liveRooms[roomId] && !isHostOf(sock.id, roomId)) deny(sock, roomId, "room cover"); return; }
    const cover = typeof data.cover === "string" ? data.cover : "";
    const ok = (cover.startsWith("data:image/") && cover.length <= 200000) || (cover.length <= 30 && /^[a-z0-9_-]+$/i.test(cover));
    if (!ok) return;
    liveRooms[roomId].cover = cover;
    liveRooms[roomId].theme = cover;
    io.to(roomId).emit("room cover", { room: roomId, cover: cover });
    broadcastLiveList();
  });
  sock.on("room title", (data) => { // v53: host room ka title badle — sab ko dikhe + Home card update
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId) || !liveRooms[roomId]) { if (liveRooms[roomId] && !isHostOf(sock.id, roomId)) deny(sock, roomId, "room title"); return; }
    const title = typeof data.title === "string" ? data.title.slice(0, 60).trim() : "";
    if (!title) return;
    liveRooms[roomId].title = title;
    io.to(roomId).emit("room title", { room: roomId, title: title });
    broadcastLiveList();
  });
  // v67: Room settings — host Room mode (open/invitation) + Guests can speak freely badle — sab ko batayein
  sock.on("room settings", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId) || !liveRooms[roomId]) { if (liveRooms[roomId] && !isHostOf(sock.id, roomId)) deny(sock, roomId, "room settings"); return; }
    const live = liveRooms[roomId];
    if (data.roomMode === "open" || data.roomMode === "invitation" || data.roomMode === "invite") live.roomMode = data.roomMode === "invite" ? "invitation" : data.roomMode; // v107: "invite" bhi "invitation" mein normalize karein (Go Live tab ka purana value)
    if (typeof data.speakFree === "boolean") live.speakFree = data.speakFree;
    io.to(roomId).emit("room settings", { room: roomId, roomMode: live.roomMode, speakFree: live.speakFree });
  });
  sock.on("room tag", (data) => { // v53: host room ka tag badle — sab ko dikhe
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId) || !liveRooms[roomId]) { if (liveRooms[roomId] && !isHostOf(sock.id, roomId)) deny(sock, roomId, "room tag"); return; }
    const tag = typeof data.tag === "string" ? data.tag.slice(0, 20).trim() : "";
    liveRooms[roomId].tag = tag;
    io.to(roomId).emit("room tag", { room: roomId, tag: tag });
    broadcastLiveList();
  });
  sock.on("boost room", (data) => { // v57: host room boost kare — 100 coins = 10 minute, Home feed mein sab se ooper
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId) || !liveRooms[roomId]) { if (liveRooms[roomId] && !isHostOf(sock.id, roomId)) deny(sock, roomId, "boost room"); return; }
    const hostName = liveRooms[roomId].host;
    const users = loadUsers();
    const hostKey = findUserKey(users, hostName);
    if (!hostKey) { sock.emit("boost failed", { room: roomId, error: "Please sign up first." }); return; }
    normalizeUser(users[hostKey], users);
    if (users[hostKey].coins < BOOST_COST) {
      sock.emit("boost failed", { room: roomId, error: "Not enough coins — you need 100 coins. Get 500 free coins daily from Profile.", coins: users[hostKey].coins });
      return;
    }
    const prevBoostCoins = users[hostKey].coins;
    users[hostKey].coins -= BOOST_COST;
    if (!saveUsers(users)) { sock.emit("boost failed", { room: roomId, error: "Coins could not be saved — please try again." }); return; }
    logTx(hostKey, "boost", -BOOST_COST, "Room boost — " + roomId, { prevBalance: prevBoostCoins, newBalance: users[hostKey].coins }); // V94: boost bhi tx mein (pehle log nahi hota tha)
    const room = liveRooms[roomId];
    room.boostedUntil = Math.max(room.boostedUntil || 0, Date.now()) + BOOST_DURATION; // pehle se Boost hai to 10 minute aur barh jayenge
    io.to(roomId).emit("room boost", { room: roomId, boostedUntil: room.boostedUntil });
    sock.emit("boost ok", { room: roomId, boostedUntil: room.boostedUntil, coins: users[hostKey].coins });
    emitChatToRoom(roomId, { name: "System", text: "\u26a1 Room boosted — top of the Home feed for 10 minutes!" });
    broadcastLiveList();
    setTimeout(() => { if (liveRooms[roomId] && (liveRooms[roomId].boostedUntil || 0) <= Date.now()) broadcastLiveList(); }, BOOST_DURATION + 1000); // v57: Boost khatam ho to feed update
  });
  sock.on("room announcement", (data) => { // v53: host ka elaan — room ki chat mein sab ko System line
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId) || !liveRooms[roomId]) { if (liveRooms[roomId] && !isHostOf(sock.id, roomId)) deny(sock, roomId, "room announcement"); return; }
    const text = typeof data.text === "string" ? data.text.slice(0, 120).trim() : "";
    if (!text) return;
    emitChatToRoom(roomId, { name: "System", text: "📢 " + text });
  });
  sock.on("room theme", (data) => { // v26: host background badle — sab viewers ko batayein
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "room theme"); return; }
    const theme = typeof data.theme === "string" ? data.theme.slice(0, 20) : "";
    if (!theme || !liveRooms[roomId]) return;
    liveRooms[roomId].theme = theme;
    io.to(roomId).emit("room theme", { room: roomId, theme: theme });
  });
  // v28: PK Battle events
  sock.on("pk request", (data) => {
    if (!data || typeof data !== "object") return;
    const toRoom = typeof data.toRoom === "string" ? data.toRoom : "";
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "pk request"); return; }
    if (!toRoom || toRoom === joinedRoom || !liveRooms[toRoom]) return;
    // V109: PK ab Audio room mein bhi chalta hai (avatar split-screen) — video-only pabandi khatam.
    if (pkForRoom(joinedRoom) || pkForRoom(toRoom)) { io.to(sock.id).emit("pk declined", { reason: "busy" }); return; }
    if (pkPendingForRoom(joinedRoom) || pkPendingForRoom(toRoom)) { io.to(sock.id).emit("pk declined", { reason: "pending" }); return; }
    let durationSec = parseInt(data.durationSec, 10);
    if (PK_DURATIONS.indexOf(durationSec) === -1) durationSec = 300;
    const inviteId = 'pki-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
    const inv = { id: inviteId, kind: 'battle', fromRoom: joinedRoom, toRoom: toRoom, fromName: liveRooms[joinedRoom].host, toName: liveRooms[toRoom].host, durationSec: durationSec, rematchOf: null, createdAt: Date.now(), timer: null };
    inv.timer = setTimeout(() => clearPkPending(inviteId, 'expired'), PK_INVITE_TTL);
    pkPending[inviteId] = inv;
    io.to(liveRooms[toRoom].hostId).emit("pk invite", { inviteId: inviteId, fromRoom: joinedRoom, fromName: liveRooms[joinedRoom].host, fromDisplayName: displayNameFor(liveRooms[joinedRoom].host), fromHostId: sock.id, durationSec: durationSec, expiresAt: Date.now() + PK_INVITE_TTL }); // V115: fromDisplayName — server-side resolve
    io.to(sock.id).emit("pk invite sent", { inviteId: inviteId, toRoom: toRoom, toName: liveRooms[toRoom].host, toDisplayName: displayNameFor(liveRooms[toRoom].host), durationSec: durationSec }); // V115: toDisplayName — server-side resolve
  });
  sock.on("pk accept", (data) => {
    if (!data || typeof data !== "object") return;
    const fromRoom = typeof data.fromRoom === "string" ? data.fromRoom : "";
    const inviteId = typeof data.inviteId === "string" ? data.inviteId : "";
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "pk accept"); return; }
    if (!fromRoom || !liveRooms[fromRoom] || !liveRooms[joinedRoom]) return;
    if (pkForRoom(joinedRoom) || pkForRoom(fromRoom)) return;
    // V109: sirf asal pending invitation accept ho sakti hai (inviteId match zaroori — forged accept nahi).
    const inv = inviteId ? pkPending[inviteId] : null;
    if (!inv || inv.kind !== 'battle' || inv.fromRoom !== fromRoom || inv.toRoom !== joinedRoom) return;
    if (inv.timer) clearTimeout(inv.timer);
    delete pkPending[inviteId];
    createPkBattle(fromRoom, joinedRoom, inv.durationSec, null);
  });
  sock.on("pk reject", (data) => {
    if (!data || typeof data !== "object") return;
    const fromRoom = typeof data.fromRoom === "string" ? data.fromRoom : "";
    const inviteId = typeof data.inviteId === "string" ? data.inviteId : "";
    if (!fromRoom || !liveRooms[fromRoom]) return;
    if (inviteId && pkPending[inviteId]) { if (pkPending[inviteId].timer) clearTimeout(pkPending[inviteId].timer); delete pkPending[inviteId]; }
    io.to(liveRooms[fromRoom].hostId).emit("pk declined", { reason: "declined" });
  });
  sock.on("pk cancel", (data) => { // V109: challenger apni pending invitation wapas le
    if (!data || typeof data !== "object") return;
    const inviteId = typeof data.inviteId === "string" ? data.inviteId : "";
    const toRoom = typeof data.toRoom === "string" ? data.toRoom : "";
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "pk cancel"); return; }
    const inv = inviteId ? pkPending[inviteId] : pkPendingForRoom(joinedRoom);
    if (!inv || inv.fromRoom !== joinedRoom) return;
    if (toRoom && inv.toRoom !== toRoom) return;
    if (inv.timer) clearTimeout(inv.timer);
    delete pkPending[inv.id];
    if (liveRooms[inv.toRoom]) io.to(liveRooms[inv.toRoom].hostId).emit("pk invite cancelled", { inviteId: inv.id, fromRoom: inv.fromRoom });
    io.to(sock.id).emit("pk invite cancelled", { inviteId: inv.id, toRoom: inv.toRoom, cancelledByMe: true });
  });
  sock.on("pk rematch", (data) => { // V109: pichli PK ka rematch maangein (10 min ke andar, wahi opponent)
    if (!data || typeof data !== "object") return;
    const toRoom = typeof data.toRoom === "string" ? data.toRoom : "";
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "pk rematch"); return; }
    if (!toRoom || toRoom === joinedRoom || !liveRooms[toRoom]) return;
    if (pkForRoom(joinedRoom) || pkForRoom(toRoom)) { io.to(sock.id).emit("pk rematch declined", { reason: "busy" }); return; }
    if (pkPendingForRoom(joinedRoom) || pkPendingForRoom(toRoom)) { io.to(sock.id).emit("pk rematch declined", { reason: "pending" }); return; }
    const last = pkLastResult[joinedRoom];
    if (!last || last.opponentRoom !== toRoom || Date.now() - last.endedAt > 10 * 60 * 1000) { io.to(sock.id).emit("pk rematch declined", { reason: "no-recent-battle" }); return; }
    const inviteId = 'pki-' + Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
    const inv = { id: inviteId, kind: 'rematch', fromRoom: joinedRoom, toRoom: toRoom, fromName: liveRooms[joinedRoom].host, toName: liveRooms[toRoom].host, durationSec: last.durationSec || 300, rematchOf: last.pkId, createdAt: Date.now(), timer: null };
    inv.timer = setTimeout(() => clearPkPending(inviteId, 'expired'), PK_INVITE_TTL);
    pkPending[inviteId] = inv;
    io.to(liveRooms[toRoom].hostId).emit("pk rematch invite", { inviteId: inviteId, fromRoom: joinedRoom, fromName: liveRooms[joinedRoom].host, fromDisplayName: displayNameFor(liveRooms[joinedRoom].host), durationSec: inv.durationSec, prevPkId: last.pkId, prevScoreA: last.scoreA, prevScoreB: last.scoreB, prevWinnerName: last.winnerName || null, prevWinnerDisplayName: last.winnerName ? displayNameFor(last.winnerName) : null }); // V115: display names — server-side resolve
    io.to(sock.id).emit("pk rematch sent", { inviteId: inviteId, toRoom: toRoom, toName: liveRooms[toRoom].host, toDisplayName: displayNameFor(liveRooms[toRoom].host) }); // V115: toDisplayName — server-side resolve
  });
  sock.on("pk rematch accept", (data) => {
    if (!data || typeof data !== "object") return;
    const fromRoom = typeof data.fromRoom === "string" ? data.fromRoom : "";
    const inviteId = typeof data.inviteId === "string" ? data.inviteId : "";
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "pk rematch accept"); return; }
    if (!fromRoom || !liveRooms[fromRoom] || !liveRooms[joinedRoom]) return;
    if (pkForRoom(joinedRoom) || pkForRoom(fromRoom)) return;
    const inv = inviteId ? pkPending[inviteId] : null;
    if (!inv || inv.kind !== 'rematch' || inv.fromRoom !== fromRoom || inv.toRoom !== joinedRoom) return;
    if (inv.timer) clearTimeout(inv.timer);
    delete pkPending[inviteId];
    createPkBattle(fromRoom, joinedRoom, inv.durationSec, inv.rematchOf);
  });
  sock.on("pk rematch reject", (data) => {
    if (!data || typeof data !== "object") return;
    const fromRoom = typeof data.fromRoom === "string" ? data.fromRoom : "";
    const inviteId = typeof data.inviteId === "string" ? data.inviteId : "";
    if (!fromRoom || !liveRooms[fromRoom]) return;
    if (inviteId && pkPending[inviteId]) { if (pkPending[inviteId].timer) clearTimeout(pkPending[inviteId].timer); delete pkPending[inviteId]; }
    io.to(liveRooms[fromRoom].hostId).emit("pk rematch declined", { reason: "declined" });
  });
  sock.on("pk score", (data) => { // V109: client se score kabhi accept nahi — sirf server gift path se banta hai
    deny(sock, joinedRoom || "", "pk score");
  });
  // ---- V109: Music state-sync (host-only controls; guests sirf sunte hain) ----
  sock.on("music play", (data) => {
    if (!data || typeof data !== "object") return;
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music play"); return; }
    const trackId = typeof data.trackId === "string" ? data.trackId : "";
    const track = musicTrackById(joinedRoom, trackId);
    if (!track) return; // sirf authorized track (library ya is room ka upload)
    musicPlayTrack(joinedRoom, track);
  });
  sock.on("music pause", () => {
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music pause"); return; }
    const m = roomMusic[joinedRoom]; if (!m || !m.playing) return;
    m.positionMs = Date.now() - (m.startedAt || Date.now());
    m.playing = false;
    broadcastMusicState(joinedRoom);
  });
  sock.on("music resume", () => {
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music resume"); return; }
    const m = roomMusic[joinedRoom]; if (!m || m.playing) return;
    m.startedAt = Date.now() - (m.positionMs || 0);
    m.playing = true;
    broadcastMusicState(joinedRoom);
  });
  sock.on("music stop", () => {
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music stop"); return; }
    const m = roomMusic[joinedRoom]; if (!m) return;
    delete roomMusic[joinedRoom];
    io.to(joinedRoom).emit("music stopped", { room: joinedRoom });
  });
  sock.on("music next", () => {
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music next"); return; }
    const q = musicQueueFor(joinedRoom);
    if (!q.length) return;
    const cur = roomMusic[joinedRoom];
    let idx = cur ? q.findIndex((t) => t.id === cur.trackId) : -1;
    idx = (idx + 1) % q.length;
    musicPlayTrack(joinedRoom, q[idx]);
  });
  sock.on("music prev", () => {
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music prev"); return; }
    const q = musicQueueFor(joinedRoom);
    if (!q.length) return;
    const cur = roomMusic[joinedRoom];
    let idx = cur ? q.findIndex((t) => t.id === cur.trackId) : 0;
    idx = (idx - 1 + q.length) % q.length;
    musicPlayTrack(joinedRoom, q[idx]);
  });
  sock.on("music volume", (data) => {
    if (!data || typeof data !== "object") return;
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) { if (joinedRoom && !isHostOf(sock.id, joinedRoom)) deny(sock, joinedRoom, "music volume"); return; }
    let v = parseInt(data.volume, 10); if (isNaN(v)) return; v = Math.max(0, Math.min(100, v));
    const m = roomMusic[joinedRoom]; if (!m) return;
    m.volume = v; broadcastMusicState(joinedRoom);
  });
  sock.on("pk end", () => {
    if (!joinedRoom || !isHostOf(sock.id, joinedRoom)) return;
    const pk = pkForRoom(joinedRoom);
    if (pk) endPk(pk.id, 'ended');
  });
  sock.on("pk offer", (data) => { // v28: PK video signalling relay
    if (!data || typeof data !== "object" || !pkForRoom(joinedRoom)) return;
    const to = typeof data.to === "string" ? data.to : "";
    if (!to || !data.sdp) return;
    io.to(to).emit("pk offer", { from: sock.id, room: joinedRoom, kind: data.kind, sdp: data.sdp });
  });
  sock.on("pk answer", (data) => {
    if (!data || typeof data !== "object" || !pkForRoom(joinedRoom)) return;
    const to = typeof data.to === "string" ? data.to : "";
    if (!to || !data.sdp) return;
    io.to(to).emit("pk answer", { from: sock.id, room: joinedRoom, kind: data.kind, sdp: data.sdp });
  });
  sock.on("pk ice", (data) => {
    if (!data || typeof data !== "object" || !pkForRoom(joinedRoom)) return;
    const to = typeof data.to === "string" ? data.to : "";
    if (!to || !data.candidate) return;
    io.to(to).emit("pk ice", { from: sock.id, room: joinedRoom, kind: data.kind, candidate: data.candidate });
  });
  sock.on("camera state", (data) => { // v23: host camera on/off — sab viewers ko batayein
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "camera state"); return; }
    const on = data.on !== false;
    if (liveRooms[roomId]) liveRooms[roomId].cameraOn = on;
    io.to(roomId).emit("camera state", { room: roomId, on: on });
  });

  // ---- v20: Multi-guest seats — request / approve / reject / leave / kick ----
  function emitGuestRequestsToStaff(roomId){ // V114: pending join requests ki list — host + room admins ko (admin sirf dekhta hai)
    const live = liveRooms[roomId]; if (!live) return;
    const payload = { room: roomId, requests: live.joinRequests || [] };
    if (live.hostId) io.to(live.hostId).emit("guest requests", payload);
    try { io.sockets.sockets.forEach(function(s){ if (s && s.id !== live.hostId && s.data && s.data.userName && isRoomAdminNameServer(live, s.data.userName) && socketRoom[s.id] === roomId) s.emit("guest requests", payload); }); } catch(e){}
  }
  sock.on("guest request", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const name = cleanName(data.name) || (sock.data && sock.data.userName) || "Guest";
    const live = liveRooms[roomId];
    if (!live) return;
    if (live.multiGuest === false) { sock.emit("guest request failed", { room: roomId, reason: "off" }); return; } // v22
    if (socketRoom[sock.id] !== roomId) return;
    if (roomHiddenFor(name, live.host)) { sock.emit("guest request failed", { room: roomId, reason: "blocked" }); return; }
    if (isKickedFromRoom(roomId, name)) { sock.emit("guest request failed", { room: roomId, reason: "kicked" }); return; } // v34
    if (seatsFor(roomId).some((x) => x && x.guestId === sock.id)) return; // pehle se guest hai
    if (seatsFor(roomId).every(Boolean)) { sock.emit("guest request failed", { room: roomId, reason: "full" }); return; }
    // v67: Invitation mode — guest ki request host ko bhejein, khud seat na dein (host seat chunega)
    if (live.roomMode === "invitation") {
      live.joinRequests = live.joinRequests || [];
      if (!live.joinRequests.some((r) => r.guestId === sock.id)) {
        live.joinRequests.push({ guestId: sock.id, name: name, displayName: displayNameFor(name), seat: parseInt(data.seat, 10) || 0 }); // V115: displayName — server-side resolve
      }
      io.to(live.hostId).emit("guest request", { room: roomId, guestId: sock.id, name: name, displayName: displayNameFor(name), seat: parseInt(data.seat, 10) || 0 }); // V115: displayName — server-side resolve
      emitGuestRequestsToStaff(roomId); // V114: nayi request — host + admins ko taaza list (admin sirf dekhta hai, approve host-only hai)
      sock.emit("guest request sent", { room: roomId });
      return;
    }
    const seatsNow = seatsFor(roomId);
    const wantSeat = parseInt(data.seat, 10);
    if (wantSeat >= 1 && wantSeat <= seatsNow.length) { // v36: seat par tap — khud-ba-khud seat (host ki approve nahi)
      if (seatsNow[wantSeat - 1]) { sock.emit("guest request failed", { room: roomId, reason: "taken" }); return; }
      guestSeq[roomId] = (guestSeq[roomId] || 0) + 1;
      seatsNow[wantSeat - 1] = { seat: wantSeat, guestId: sock.id, name: name, seq: guestSeq[roomId], hostMuted: live.speakFree === false }; // v67: speak freely OFF ho to naya guest mute hoke baithe
      bumpSeatJoins(roomId, name); // V109: guest participation (seat joins count)
      io.to(sock.id).emit("guest approved", { room: roomId, seat: wantSeat, hostId: live.hostId, muted: seatsNow[wantSeat - 1].hostMuted });
      broadcastSeats(roomId);
      emitChatToRoom(roomId, { room: roomId, name: "System", text: displayNameFor(name) + " sat on seat " + wantSeat }); // V115: text mein displayName — server-side resolve
      return;
    }
    // v47: Join button (bina seat) — pehli khaali seat par khud-ba-khud beth jayein, host ki approve nahi
    const firstFree = seatsNow.findIndex((x) => !x);
    if (firstFree === -1) { sock.emit("guest request failed", { room: roomId, reason: "full" }); return; }
    guestSeq[roomId] = (guestSeq[roomId] || 0) + 1;
    seatsNow[firstFree] = { seat: firstFree + 1, guestId: sock.id, name: name, seq: guestSeq[roomId], hostMuted: live.speakFree === false, joinedAt: Date.now() }; // v67: speak freely; V114: joinedAt — seat info "Time joined" ke liye OFF ho to naya guest mute hoke baithe
    bumpSeatJoins(roomId, name); // V109: guest participation (seat joins count)
    io.to(sock.id).emit("guest approved", { room: roomId, seat: firstFree + 1, hostId: live.hostId, muted: seatsNow[firstFree].hostMuted });
    broadcastSeats(roomId);
    emitChatToRoom(roomId, { room: roomId, name: "System", text: displayNameFor(name) + " sat on seat " + (firstFree + 1) }); // V115: text mein displayName — server-side resolve
  });

  sock.on("guest approve", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    const name = cleanName(data.name) || "Guest";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "guest approve"); return; }
    if (socketRoom[guestId] !== roomId) return; // guest ab room mein nahi
    const seats = seatsFor(roomId);
    if (seats.some((x) => x && x.guestId === guestId)) return;
    const wantSeat = parseInt(data.seat, 10); // v32: host seat chune — khaali ho to wahi, warna pehli khaali
    const idx = (wantSeat >= 1 && wantSeat <= seats.length && !seats[wantSeat - 1]) ? wantSeat - 1 : seats.findIndex((x) => !x);
    if (idx === -1) { sock.emit("guest request failed", { room: roomId, reason: "full" }); return; }
    guestSeq[roomId] = (guestSeq[roomId] || 0) + 1;
    seats[idx] = { seat: idx + 1, guestId: guestId, name: name, seq: guestSeq[roomId], hostMuted: liveRooms[roomId].speakFree === false, joinedAt: Date.now() }; // v67: speak freely OFF ho to naya guest mute hoke baithe; V114: joinedAt — profile card mein "Time Joined"
    bumpSeatJoins(roomId, name); // V109: guest participation (seat joins count)
    removeJoinRequest(roomId, guestId); // v67: approve hua — pending request khatam
    io.to(guestId).emit("guest approved", { room: roomId, seat: idx + 1, hostId: sock.id, muted: seats[idx].hostMuted });
    broadcastSeats(roomId);
  });

  // v66: host ki seat invite — viewer ko seat ki daawat (viewer Accept kare to khud "guest request" se seat le)
  sock.on("seat invite", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const toId = typeof data.toId === "string" ? data.toId : "";
    const seat = parseInt(data.seat, 10) || 0;
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "seat invite"); return; }
    if (!toId || socketRoom[toId] !== roomId) return;
    const live = liveRooms[roomId]; if (!live) return;
    io.to(toId).emit("seat invite", { room: roomId, seat: seat, fromName: live.host, fromDisplayName: displayNameFor(live.host), hostId: sock.id }); // V115: fromDisplayName — server-side resolve
  });
  sock.on("seat invite decline", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const hostId = typeof data.toHostId === "string" ? data.toHostId : "";
    if (!roomId || !hostId) return;
    const me = (sock.data && sock.data.userName) || "";
    io.to(hostId).emit("seat invite declined", { room: roomId, name: me, displayName: displayNameFor(me) }); // V115: displayName — server-side resolve
  });

  sock.on("guest reject", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "guest reject"); return; }
    removeJoinRequest(roomId, guestId); // v67: reject hua — pending request khatam
    io.to(guestId).emit("guest rejected", { room: roomId });
  });

  sock.on("guest leave", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (socketRoom[sock.id] !== roomId) return;
    removeJoinRequest(roomId, sock.id); // v67: guest gaya — pending request bhi khatam
    freeGuestSeat(roomId, sock.id);
  });

  sock.on("guest kick", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    if (!isHostOf(sock.id, roomId) && !isRoomAdmin(sock, roomId)) { deny(sock, roomId, "guest kick"); return; } // v32: admin bhi kick kar sakta hai
    if (guestId === sock.id) return; // v36: khud ko kick nahi
    const seat = seatsFor(roomId).find((x) => x && x.guestId === guestId);
    if (!isHostOf(sock.id, roomId) && seat && isRoomAdminNameServer(liveRooms[roomId], seat.name)) { deny(sock, roomId, "guest kick"); return; } // v108: admin doosre admin ko kick nahi kar sakta
    removeJoinRequest(roomId, guestId); // v67: kick hua — pending request bhi khatam
    if (liveRooms[roomId]) liveRooms[roomId].speakQueue = (liveRooms[roomId].speakQueue || []).filter(function(q){ return q.guestId !== guestId; }); // V109: kick hua — raise-hand queue se bhi hatayein
    if (freeGuestSeat(roomId, guestId)) { if (seat) kickFromRoom(roomId, seat.name); roomModLog(roomId, "kick", (sock.data && sock.data.userName) || "", seat ? seat.name : guestId, { guestId: guestId }); io.to(guestId).emit("guest removed", { room: roomId }); // V114: kick = room se nikaalein (pehle sirf seat khaali hoti thi, guest viewer bana rehta tha) — "you were kicked" client closeRoom() karta hai
      for (const [, x] of io.sockets.sockets) { const sName = (x.data && x.data.userName) || ""; if ((x.id === guestId || (seat && sName.toLowerCase() === (seat.name || "").toLowerCase())) && x.rooms.has(roomId)) { x.leave(roomId); if (socketRoom[x.id] === roomId) delete socketRoom[x.id]; x.emit("you were kicked", { room: roomId, message: "The host removed you from this live." }); } }
      broadcastViewers(roomId); } // v34: kick = is live mein dobara nahi
  });

  // V114: Remove from Seat — sirf seat se hatayein, viewer rehne dein (kick NA karein — dobara aa sakta hai).
  sock.on("remove from seat", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    if (!isHostOf(sock.id, roomId) && !isRoomAdmin(sock, roomId)) { deny(sock, roomId, "remove from seat"); return; } // host ya admin
    if (guestId === sock.id) return; // khud ko nahi
    const seat = seatsFor(roomId).find((x) => x && x.guestId === guestId);
    if (!seat) return; // seat par hai hi nahi
    if (!isHostOf(sock.id, roomId) && seat && isRoomAdminNameServer(liveRooms[roomId], seat.name)) { deny(sock, roomId, "remove from seat"); return; } // v108: admin doosre admin ko seat se nahi hata sakta
    removeJoinRequest(roomId, guestId);
    if (liveRooms[roomId]) liveRooms[roomId].speakQueue = (liveRooms[roomId].speakQueue || []).filter(function(q){ return q.guestId !== guestId; });
    if (freeGuestSeat(roomId, guestId)) { roomModLog(roomId, "remove-seat", (sock.data && sock.data.userName) || "", seat.name, { guestId: guestId, seat: seat.seat }); io.to(guestId).emit("guest removed", { room: roomId }); sock.emit("seat removed", { room: roomId, target: seat.name }); }
  });

  // v32: Kick viewer — room se nikaale, block NA kare (block alag option hai)
  sock.on("kick viewer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const target = cleanName(data.target);
    if (!roomId || !target || !liveRooms[roomId]) return;
    if (!isHostOf(sock.id, roomId) && !isRoomAdmin(sock, roomId)) { deny(sock, roomId, "kick viewer"); return; }
    if (liveRooms[roomId].host.toLowerCase() === target.toLowerCase()) return; // host ko kick nahi
    if ((sock.data.userName || "").toLowerCase() === target.toLowerCase()) return; // v36: khud ko kick nahi
    if (!isHostOf(sock.id, roomId) && isRoomAdminNameServer(liveRooms[roomId], target)) { deny(sock, roomId, "kick viewer"); return; } // v108: admin doosre admin ko kick nahi kar sakta
    kickFromRoom(roomId, target); // v34: is live mein dobara nahi aa sakta
    roomModLog(roomId, "kick", (sock.data && sock.data.userName) || "", target, {}); // V109: mod history
    for (const [, x] of io.sockets.sockets) {
      const sName = (x.data && x.data.userName) || "";
      if (sName && sName.toLowerCase() === target.toLowerCase() && x.rooms.has(roomId)) {
        x.leave(roomId);
        if (socketRoom[x.id] === roomId) delete socketRoom[x.id];
        x.emit("you were kicked", { room: roomId, message: "The host removed you from this live." });
      }
    }
    sock.emit("viewer kicked", { room: roomId, target: target });
    broadcastViewers(roomId); // V100: kick ke baad baqi viewers ko naya count bhejein (warna 3 par atka rehta hai)
  });

  // v32: Room admin — host kisi ko admin banaye / hataye
  sock.on("make admin", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const target = cleanName(data.target);
    if (!roomId || !target || !liveRooms[roomId]) return;
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "make admin"); return; }
    if (liveRooms[roomId].host.toLowerCase() === target.toLowerCase()) return;
    liveRooms[roomId].admins = liveRooms[roomId].admins || [];
    if (!liveRooms[roomId].admins.some((a) => a.toLowerCase() === target.toLowerCase())) liveRooms[roomId].admins.push(target);
    io.to(roomId).emit("room admins", { room: roomId, admins: liveRooms[roomId].admins, adminDisplayNames: liveRooms[roomId].admins.map(displayNameFor) }); // V115: adminDisplayNames — server-side resolve
    emitGuestRequestsToStaff(roomId); // V114: naya admin bane to pending requests ki list bhi usay mile (warna uske paas khaali list rehti)
  });
  sock.on("remove admin", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const target = cleanName(data.target);
    if (!roomId || !target || !liveRooms[roomId]) return;
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "remove admin"); return; }
    liveRooms[roomId].admins = (liveRooms[roomId].admins || []).filter((a) => a.toLowerCase() !== target.toLowerCase());
    io.to(roomId).emit("room admins", { room: roomId, admins: liveRooms[roomId].admins, adminDisplayNames: liveRooms[roomId].admins.map(displayNameFor) }); // V115: adminDisplayNames — server-side resolve
  });

  // v31: Mute system — guest khud ko mute kare; host guest ko mute kare (guest khud unmute nahi kar sakta)
  // ===== V123: Room reactions — TARGET-based floating (server-side validate + throttle; client-sent displayName kabhi trust nahi) =====
  const REACT_OK = new Set(["❤️","😂","🔥","👏","🎉","😮","😍","⭐","🌹","🥇","👑","🎤","☕","💋","💖","💘","💝","🎸","🎧","🤩","🫖","🍵","🧋","🍪","🍩","🎆","🎊","💓","🌟","✨","💥"]); // V121: 8 reactions + 17 stickers + 6 animated effects = 31
  sock.on("room reaction", (data) => {
    if (!data || typeof data !== "object") return;
    if (!joinedRoom || !liveRooms[joinedRoom]) return;
    const emoji = typeof data.emoji === "string" ? data.emoji : "";
    if (!REACT_OK.has(emoji)) return; // sirf allowlist
    const now = Date.now();
    if (sock.data.lastReactionAt && now - sock.data.lastReactionAt < 1000) return; // V118: 1 sec mein 1 reaction — zyada chup chaap drop
    sock.data.lastReactionAt = now;
    const name = (sock.data && sock.data.userName) || "Guest";
    let seat = 0, isHost = false;
    if (isHostOf(sock.id, joinedRoom)) { isHost = true; }
    else { const s = seatsFor(joinedRoom).find((x) => x && x.guestId === sock.id); if (s) seat = s.seat || 0; }
    /* V123: target validation — host hamesha valid; guest target sirf tab jab seat abhi bhari ho (server-side resolve, client ka naam kabhi trust nahi). */
    let target = { type: "host" };
    let targetDisplayName = displayNameFor(liveRooms[joinedRoom].host || "");
    const t = (data.target && typeof data.target === "object") ? data.target : null;
    if (t && t.type === "guest") {
      const tn = parseInt(t.seat, 10) || 0;
      const occ = (tn >= 1 && tn <= seatCount(joinedRoom)) ? seatsFor(joinedRoom).find((x) => x && x.seat === tn) : null; // V125: target seat validate per-mode capacity se (Multi mein 1-8, Audio mein 1-18)
      if (!occ) return; // khaali/ghalat seat par reaction chup chaap drop
      target = { type: "guest", seat: tn };
      targetDisplayName = displayNameFor(occ.name || "");
    }
    io.to(joinedRoom).emit("room reaction", { room: joinedRoom, emoji: emoji, name: name, displayName: displayNameFor(name), seat: seat, isHost: isHost, target: target, targetDisplayName: targetDisplayName });
  });
  sock.on("guest mute self", (data) => {
    if (!data || typeof data !== "object") return;
    if (!joinedRoom || !liveRooms[joinedRoom]) return;
    const seat = seatsFor(joinedRoom).find((x) => x && x.guestId === sock.id);
    if (!seat) return; // sirf seated guest
    // V109: host-muted guest khud ko unmute NAHI kar sakta — server par block (raise-hand accept bhi explicit host-mute nahi kholta)
    if (seat.hostMuted && data.muted === false) { io.to(sock.id).emit("guest mute", { room: joinedRoom, muted: true }); return; }
    seat.selfMuted = !!data.muted;
    broadcastSeats(joinedRoom);
  });
  sock.on("guest camera state", (data) => { // v65: guest ne camera band/khola — sab ko avatar dikhe
    if (!data || typeof data !== "object") return;
    if (!joinedRoom || !liveRooms[joinedRoom]) return;
    const seat = seatsFor(joinedRoom).find((x) => x && x.guestId === sock.id);
    if (!seat) return; // sirf seated guest
    seat.camOff = !data.on;
    broadcastSeats(joinedRoom);
  });
  sock.on("guest mute", (data) => {
    if (!data || typeof data !== "object") return;
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    if (!joinedRoom || !guestId) return;
    const isH = isHostOf(sock.id, joinedRoom);
    const isA = isRoomAdmin(sock, joinedRoom);
    if (!isH && !isA) { deny(sock, joinedRoom, "guest mute"); return; } // v108: host + admin mute kar sakte hain (v65 wala host-only hata diya)
    if (guestId === sock.id) return; // v36: khud ko host-mute nahi (self-mute alag hai)
    const seat = seatsFor(joinedRoom).find((x) => x && x.guestId === guestId);
    if (!seat) return;
    if (!isH && isRoomAdminNameServer(liveRooms[joinedRoom], seat.name)) { deny(sock, joinedRoom, "guest mute"); return; } // v108: admin doosre admin ko mute nahi kar sakta
    seat.hostMuted = !!data.muted;
    seat.mutedByHost = !!data.muted; // V109: explicit host/admin mute — raise-hand accept is ko nahi kholta
    roomModLog(joinedRoom, data.muted ? "mute" : "unmute", (sock.data && sock.data.userName) || "", seat.name, { guestId: guestId }); // V109: mod history
    broadcastSeats(joinedRoom);
    io.to(guestId).emit("guest mute", { room: joinedRoom, muted: seat.hostMuted });
  });

  // ===== V109: Raise hand / speak-request queue — guest haath uthaye, host accept/reject kare =====
  sock.on("raise hand", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const live = liveRooms[roomId];
    if (!live || socketRoom[sock.id] !== roomId) return;
    const name = cleanName(data.name) || (sock.data && sock.data.userName) || "Guest";
    if (isKickedFromRoom(roomId, name) || roomHiddenFor(name, live.host)) { sock.emit("speak request failed", { room: roomId, reason: "blocked" }); return; }
    live.speakQueue = live.speakQueue || [];
    if (live.speakQueue.some(function(q){ return q.guestId === sock.id; })) return; // pehle se queue mein
    live.speakQueue.push({ guestId: sock.id, name: name, time: Date.now() });
    sock.emit("hand raised", { room: roomId });
    broadcastSpeakQueue(roomId);
  });
  sock.on("cancel raise hand", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const live = liveRooms[roomId];
    if (!live || socketRoom[sock.id] !== roomId) return;
    live.speakQueue = (live.speakQueue || []).filter(function(q){ return q.guestId !== sock.id; });
    sock.emit("hand lowered", { room: roomId });
    broadcastSpeakQueue(roomId);
  });
  sock.on("speak accept", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "speak accept"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    const q = (live.speakQueue || []).find(function(x){ return x.guestId === guestId; });
    if (!q) return;
    live.speakQueue = (live.speakQueue || []).filter(function(x){ return x.guestId !== guestId; });
    const seats = seatsFor(roomId);
    const seated = seats.find(function(x){ return x && x.guestId === guestId; });
    const hostName = (sock.data && sock.data.userName) || live.host || "";
    if (seated) { // pehle se seat par — mic permission: explicit host-mute nahi khulta, speak-free mute khulta hai
      if (!seated.mutedByHost) seated.hostMuted = false;
      broadcastSeats(roomId);
      io.to(guestId).emit("speak accepted", { room: roomId, seat: seated.seat, muted: seated.hostMuted });
      roomModLog(roomId, "speak_accept", hostName, q.name, { seat: seated.seat, muted: seated.hostMuted });
    } else {
      const idx = seats.findIndex(function(x){ return !x; });
      if (idx === -1) { sock.emit("speak request failed", { room: roomId, reason: "full" }); broadcastSpeakQueue(roomId); return; }
      guestSeq[roomId] = (guestSeq[roomId] || 0) + 1;
      seats[idx] = { seat: idx + 1, guestId: guestId, name: q.name, seq: guestSeq[roomId], hostMuted: live.speakFree === false, joinedAt: Date.now() }; // V114: joinedAt — profile card mein "Time Joined"
      bumpSeatJoins(roomId, q.name); // V109: guest participation (seat joins count)
      io.to(guestId).emit("guest approved", { room: roomId, seat: idx + 1, hostId: sock.id, muted: seats[idx].hostMuted });
      io.to(guestId).emit("speak accepted", { room: roomId, seat: idx + 1, muted: seats[idx].hostMuted });
      broadcastSeats(roomId);
      emitChatToRoom(roomId, { room: roomId, name: "System", text: displayNameFor(q.name) + " sat on seat " + (idx + 1) }); // V115: text mein displayName — server-side resolve
      roomModLog(roomId, "speak_accept", hostName, q.name, { seat: idx + 1 });
    }
    broadcastSpeakQueue(roomId);
  });
  sock.on("speak reject", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const guestId = typeof data.guestId === "string" ? data.guestId : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "speak reject"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    const q = (live.speakQueue || []).find(function(x){ return x.guestId === guestId; });
    if (!q) return;
    live.speakQueue = (live.speakQueue || []).filter(function(x){ return x.guestId !== guestId; });
    io.to(guestId).emit("speak rejected", { room: roomId });
    roomModLog(roomId, "speak_reject", (sock.data && sock.data.userName) || live.host || "", q.name, {});
    broadcastSpeakQueue(roomId);
  });

  // ===== V109: Games — host-controlled, server-authoritative =====
  sock.on("tod start", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "tod start"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    live.games = live.games || { tod: null, quiz: null, poll: null, quizScores: {}, quizRound: 0 };
    const cands = [];
    seatsFor(roomId).forEach(function(s){ if (s) cands.push({ guestId: s.guestId, name: s.name }); });
    if (!cands.length) { // koi seated guest nahi — room ke viewers mein se chunein (host ke ilawa)
      for (const [, x] of io.sockets.sockets) { if (x.rooms.has(roomId) && x.id !== live.hostId && (x.data && x.data.userName)) cands.push({ guestId: x.id, name: x.data.userName }); }
    }
    if (!cands.length) { sock.emit("game error", { room: roomId, game: "tod", reason: "no players" }); return; }
    const pick = cands[Math.floor(Math.random() * cands.length)];
    const type = data.type === "truth" || data.type === "dare" ? data.type : (Math.random() < 0.5 ? "truth" : "dare");
    const list = TOD_PROMPTS[type];
    const prompt = list[Math.floor(Math.random() * list.length)];
    live.games.tod = { id: "tod_" + Date.now().toString(36), playerId: pick.guestId, player: pick.name, playerDisplayName: displayNameFor(pick.name), type: type, prompt: prompt, status: "active", startedAt: Date.now() }; // V115: playerDisplayName — server-side resolve
    io.to(roomId).emit("game tod", { room: roomId, tod: live.games.tod });
    emitChatToRoom(roomId, { room: roomId, name: "System", text: "🎲 Truth or Dare: " + displayNameFor(pick.name) + " — " + type + "!" }); // V115: text mein displayName — server-side resolve
  });
  sock.on("tod answer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const live = liveRooms[roomId]; if (!live || !live.games || !live.games.tod) return;
    const tod = live.games.tod;
    if (tod.status !== "active" || tod.playerId !== sock.id) return; // sirf chuna gaya player jawab de sakta hai
    tod.status = data.answer === "passed" ? "passed" : "answered";
    io.to(roomId).emit("game tod", { room: roomId, tod: tod });
    emitChatToRoom(roomId, { room: roomId, name: "System", text: displayNameFor(tod.player) + (tod.status === "passed" ? " passed 🙈" : " answered ✅") }); // V115: text mein displayName — server-side resolve
  });
  sock.on("tod end", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "tod end"); return; }
    const live = liveRooms[roomId]; if (!live || !live.games) return;
    live.games.tod = null;
    io.to(roomId).emit("game tod", { room: roomId, tod: null });
  });
  sock.on("quiz start", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "quiz start"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    live.games = live.games || { tod: null, quiz: null, poll: null, quizScores: {}, quizRound: 0 };
    if (live.games.quiz) { sock.emit("game error", { room: roomId, game: "quiz", reason: "already running" }); return; }
    const qb = QUIZ_BANK[live.games.quizRound % QUIZ_BANK.length];
    live.games.quizRound++;
    live.games.quiz = { id: "quiz_" + Date.now().toString(36), question: qb.q, options: qb.options, correct: qb.correct, answers: {}, startedAt: Date.now() };
    io.to(roomId).emit("quiz start", { room: roomId, id: live.games.quiz.id, question: qb.q, options: qb.options });
  });
  sock.on("quiz answer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const live = liveRooms[roomId]; if (!live || !live.games || !live.games.quiz) return;
    if (socketRoom[sock.id] !== roomId) return;
    const quiz = live.games.quiz;
    const opt = parseInt(data.option, 10);
    if (isNaN(opt) || opt < 0 || opt >= quiz.options.length) return;
    if (quiz.answers[sock.id]) return; // ek dafa jawab — dobara nahi
    quiz.answers[sock.id] = { name: (sock.data && sock.data.userName) || "Guest", option: opt };
    const counts = quiz.options.map(function(){ return 0; });
    Object.keys(quiz.answers).forEach(function(k){ counts[quiz.answers[k].option]++; });
    io.to(roomId).emit("quiz update", { room: roomId, id: quiz.id, counts: counts, answered: Object.keys(quiz.answers).length });
  });
  sock.on("quiz end", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "quiz end"); return; }
    const live = liveRooms[roomId]; if (!live || !live.games || !live.games.quiz) return;
    const quiz = live.games.quiz;
    const counts = quiz.options.map(function(){ return 0; });
    const scorers = [];
    Object.keys(quiz.answers).forEach(function(k){ const a = quiz.answers[k]; counts[a.option]++; if (a.option === quiz.correct) scorers.push(a.name); });
    live.games.quizScores = live.games.quizScores || {};
    scorers.forEach(function(n){ live.games.quizScores[n] = (live.games.quizScores[n] || 0) + 10; });
    io.to(roomId).emit("quiz result", { room: roomId, id: quiz.id, question: quiz.question, options: quiz.options, correct: quiz.correct, counts: counts, scorers: scorers, scorerDisplayNames: scorers.map(displayNameFor), scores: live.games.quizScores, scoreList: Object.keys(live.games.quizScores).map(function(k){ return { name: k, displayName: displayNameFor(k), score: live.games.quizScores[k] }; }) }); // V115: display names — server-side resolve
    live.games.quiz = null;
  });
  sock.on("poll create", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "poll create"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    live.games = live.games || { tod: null, quiz: null, poll: null, quizScores: {}, quizRound: 0 };
    if (live.games.poll && live.games.poll.status === "open") { sock.emit("game error", { room: roomId, game: "poll", reason: "already running" }); return; }
    const q = typeof data.question === "string" ? data.question.trim().slice(0, 120) : "";
    const opts = Array.isArray(data.options) ? data.options.filter(function(o){ return typeof o === "string" && o.trim(); }).slice(0, 4).map(function(o){ return o.trim().slice(0, 40); }) : [];
    if (!q || opts.length < 2) { sock.emit("game error", { room: roomId, game: "poll", reason: "need question + 2 options" }); return; }
    live.games.poll = { id: "poll_" + Date.now().toString(36), question: q, options: opts, votes: {}, status: "open", startedAt: Date.now() };
    io.to(roomId).emit("poll start", { room: roomId, id: live.games.poll.id, question: q, options: opts, counts: pollCounts(live.games.poll), total: 0 });
  });
  sock.on("poll vote", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const live = liveRooms[roomId]; if (!live || !live.games || !live.games.poll || live.games.poll.status !== "open") return;
    if (socketRoom[sock.id] !== roomId) return;
    const poll = live.games.poll;
    const opt = parseInt(data.option, 10);
    if (isNaN(opt) || opt < 0 || opt >= poll.options.length) return;
    if (poll.votes[sock.id] !== undefined) { sock.emit("poll update", { room: roomId, id: poll.id, counts: pollCounts(poll), total: Object.keys(poll.votes).length }); return; } // ek vote — dobara nahi
    poll.votes[sock.id] = opt;
    io.to(roomId).emit("poll update", { room: roomId, id: poll.id, counts: pollCounts(poll), total: Object.keys(poll.votes).length });
  });
  sock.on("poll close", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "poll close"); return; }
    const live = liveRooms[roomId]; if (!live || !live.games || !live.games.poll) return;
    const poll = live.games.poll;
    poll.status = "closed";
    const counts = pollCounts(poll);
    let winner = 0; counts.forEach(function(c, i){ if (c > counts[winner]) winner = i; });
    io.to(roomId).emit("poll result", { room: roomId, id: poll.id, question: poll.question, options: poll.options, counts: counts, total: Object.keys(poll.votes).length, winner: winner });
    live.games.poll = null;
  });

  // ===== V109: Room rules / slow mode / moderator actions history =====
  sock.on("room rules", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "room rules"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    live.roomRules = typeof data.rules === "string" ? data.rules.slice(0, 500) : "";
    io.to(roomId).emit("room rules", { room: roomId, rules: live.roomRules });
  });
  sock.on("slow mode", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "slow mode"); return; }
    const live = liveRooms[roomId]; if (!live) return;
    const v = parseInt(data.seconds, 10);
    live.slowMode = [0, 5, 10, 30].indexOf(v) !== -1 ? v : 0;
    io.to(roomId).emit("slow mode", { room: roomId, seconds: live.slowMode });
  });
  sock.on("mod history", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (!liveRooms[roomId]) return;
    if (!isHostOf(sock.id, roomId) && !isRoomAdmin(sock, roomId)) { deny(sock, roomId, "mod history"); return; }
    sock.emit("mod history", { room: roomId, history: (roomModHistory[roomId] || []).map(function(e){ return Object.assign({}, e, { byDisplayName: displayNameFor(e.by || ""), targetDisplayName: displayNameFor(e.target || "") }); }) }); // V115: display names — server-side resolve
  });

  // ---- v20: Guest media signalling — guest offer karta hai, host answer deta hai ----
  sock.on("guest offer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const to = typeof data.to === "string" ? data.to : "";
    const sdp = data.sdp && typeof data.sdp === "object" && typeof data.sdp.sdp === "string" ? data.sdp : null;
    if (!sdp || sdp.sdp.length > 20000) return;
    if (socketRoom[sock.id] !== roomId || socketRoom[to] !== roomId) return;
    // offer ya to guest ki taraf se host ko, ya host ki taraf se guest ko (renegotiation)
    const guestOk = seatsFor(roomId).some((x) => x && x.guestId === sock.id) && isHostOf(to, roomId);
    const hostOk = isHostOf(sock.id, roomId) && seatsFor(roomId).some((x) => x && x.guestId === to);
    if (!guestOk && !hostOk) return;
    io.to(to).emit("guest offer", { from: sock.id, room: roomId, sdp: sdp });
  });

  sock.on("guest answer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const to = typeof data.to === "string" ? data.to : "";
    const sdp = data.sdp && typeof data.sdp === "object" && typeof data.sdp.sdp === "string" ? data.sdp : null;
    if (!sdp || sdp.sdp.length > 20000) return;
    if (socketRoom[sock.id] !== roomId || socketRoom[to] !== roomId) return;
    const guestOk = seatsFor(roomId).some((x) => x && x.guestId === sock.id) && isHostOf(to, roomId);
    const hostOk = isHostOf(sock.id, roomId) && seatsFor(roomId).some((x) => x && x.guestId === to);
    if (!guestOk && !hostOk) return;
    io.to(to).emit("guest answer", { from: sock.id, room: roomId, sdp: sdp });
  });

  sock.on("guest ice", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const to = typeof data.to === "string" ? data.to : "";
    if (!data.candidate || typeof data.candidate !== "object") return;
    if (socketRoom[sock.id] !== roomId || socketRoom[to] !== roomId) return;
    const ok = (isHostOf(sock.id, roomId) && seatsFor(roomId).some((x) => x && x.guestId === to)) ||
               (isHostOf(to, roomId) && seatsFor(roomId).some((x) => x && x.guestId === sock.id));
    if (!ok) return;
    io.to(to).emit("guest ice", { from: sock.id, room: roomId, candidate: data.candidate });
  });

  sock.on("watch", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    if (roomId !== joinedRoom || !liveRooms[roomId]) return;
    // v8: watcher ka naam bhi host ko bhejein — host apne live view mein
    // watcher ke naam ke saath Block button dekhega.
    const wname = cleanName(data.name) || (sock.data && sock.data.userName) || "";
    if (wname && !(sock.data && sock.data.userName)) { sock.data.userName = wname; broadcastViewers(roomId); } // v45: bina-naam viewer ka naam watch se le lein — list mein aaye
    io.to(liveRooms[roomId].hostId).emit("watcher", { watcherId: sock.id, room: roomId, name: wname, displayName: displayNameFor(wname) }); // V115: displayName — server-side resolve
    if (wname && sock.data.welcomedRoom !== roomId) { // v32: Bigo jaisa entry welcome — sab ko dikhe
      sock.data.welcomedRoom = roomId;
      emitChatToRoom(roomId, { room: roomId, name: "System", text: "Welcome, " + displayNameFor(wname) + "!" }); // V115: text mein displayName — server-side resolve
    }
  });

  // v8: host apne live room ke watcher ko block kare — sirf host kar sakta hai.
  // Watcher host ki block list mein aa jata hai aur room se nikaal diya jata hai.
  sock.on("block user", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const target = cleanName(data.target);
    if (!roomId || !target) return;
    if (!isHostOf(sock.id, roomId)) { deny(sock, roomId, "block user"); return; }
    const hostName = liveRooms[roomId].host;
    if (!hostName || hostName.toLowerCase() === target.toLowerCase()) return;
    if (!addBlock(hostName, target)) return;
    roomModLog(roomId, "block", (sock.data && sock.data.userName) || "", target, {}); // V109: mod history
    for (const [, s] of io.sockets.sockets) {
      const sName = (s.data && s.data.userName) || "";
      if (sName && sName.toLowerCase() === target.toLowerCase() && s.rooms.has(roomId)) {
        s.leave(roomId);
        if (socketRoom[s.id] === roomId) delete socketRoom[s.id];
        s.emit("you were blocked", { room: roomId, message: "The host removed you from this live." });
      }
    }
    sock.emit("user blocked", { room: roomId, target: target, targetDisplayName: displayNameFor(target) }); // V115: targetDisplayName — server-side resolve
    broadcastViewers(roomId); // V100: block ke baad baqi viewers ko naya count bhejein
  });

  sock.on("offer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const to = typeof data.to === "string" ? data.to : "";
    const sdp = data.sdp && typeof data.sdp === "object" && typeof data.sdp.sdp === "string" ? data.sdp : null;
    if (!sdp || sdp.sdp.length > 20000) return;
    if (!isHostOf(sock.id, roomId)) return;
    if (socketRoom[sock.id] !== roomId || socketRoom[to] !== roomId) return;
    io.to(to).emit("offer", { from: sock.id, room: roomId, sdp: sdp });
  });

  sock.on("answer", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const to = typeof data.to === "string" ? data.to : "";
    const sdp = data.sdp && typeof data.sdp === "object" && typeof data.sdp.sdp === "string" ? data.sdp : null;
    if (!sdp || sdp.sdp.length > 20000) return;
    if (roomId !== joinedRoom || !isHostOf(to, roomId)) return;
    if (socketRoom[sock.id] !== roomId || socketRoom[to] !== roomId) return;
    io.to(to).emit("answer", { from: sock.id, room: roomId, sdp: sdp });
  });

  sock.on("ice", (data) => {
    if (!data || typeof data !== "object") return;
    const roomId = typeof data.room === "string" ? data.room : "";
    const to = typeof data.to === "string" ? data.to : "";
    if (!data.candidate || typeof data.candidate !== "object") return;
    if (socketRoom[sock.id] !== roomId || socketRoom[to] !== roomId) return;
    io.to(to).emit("ice", { from: sock.id, room: roomId, candidate: data.candidate });
  });

  sock.on("disconnect", () => {
    delete socketRoom[sock.id];
    Object.keys(liveRooms).forEach((roomId) => {
      removeJoinRequest(roomId, sock.id); // v67: disconnect — pending request bhi khatam
      freeGuestSeat(roomId, sock.id); // v20: guest tha to seat khaali karein
      if (liveRooms[roomId].hostId === sock.id) {
        endLiveRoom(roomId);
      } else if (joinedRoom === roomId) {
        io.to(liveRooms[roomId].hostId).emit("watcher left", { watcherId: sock.id, room: roomId });
        broadcastViewers(roomId); // v29: viewer disconnect — count update
      }
    });
    joinedRoom = null;
  });
});

// V76-new: Database backup PEHLE (kisi bhi migration se pehle) — taake backup mein asal data ho, reset ke baad wala nahi.
backupDatabase(); // roz ek dafa
recoverNotifications(); // V96: crash ke baad "processing" mein phansi campaigns ko theek karein

// v58: Ek dafa ka migration — sab ke wallet mein 5000 coins (user ki hidayat:
// jitne bhi login hain aur jo aayenge, sab ke wallet saaf karke 5000 daal do).
// Pehli dafa server chale to sab users ke coins 5000 kar do, phir flag file
// bana do taake dobara na chale (restart par coins dobara reset na hon).
(function migrateCoins5000(){
  try {
    const flag = path.join(DATA_DIR, "coins5000.done");
    if (fs.existsSync(flag)) return;
    const users = loadUsers();
    const names = Object.keys(users);
    if (!names.length) { fs.writeFileSync(flag, "done"); return; }
    for (const n of names) { if (users[n] && typeof users[n] === "object") users[n].coins = 5000; }
    if (!saveUsers(users)) return; // save na ho to flag na banao — agli dafa dobara try hoga
    fs.writeFileSync(flag, "done");
    console.log("Coins migration: " + names.length + " users ke coins 5000 kar diye.");
  } catch (e) { console.error("Coins migration nahi hui:", e.message); }
})();

// V79: Ek dafa ka grant — owner (younus) ke wallet mein 1,000,000 coins (user ki hidayat:
// owner wale account mein coins 30,790 se zyada karne hain — 1M).
// Pehli dafa server chale to younus ke coins 1,000,000 kar do, phir flag file
// bana do taake dobara na chale (restart par coins dobara set na hon).
(function migrateOwnerCoins1M(){
  try {
    const flag = path.join(DATA_DIR, "coins1m.done");
    if (fs.existsSync(flag)) return;
    const users = loadUsers();
    const key = Object.keys(users).find(function(k){ return k.toLowerCase() === APP_OWNER; });
    if (!key) { fs.writeFileSync(flag, "done"); return; }
    if ((users[key].coins || 0) < 1000000) users[key].coins = 1000000;
    if (!saveUsers(users)) return; // save na ho to flag na banao — agli dafa dobara try hoga
    fs.writeFileSync(flag, "done");
    console.log("Owner coins grant: younus ke coins 1,000,000 kar diye.");
  } catch (e) { console.error("Owner coins grant nahi hua:", e.message); }
})();

if (HOST_PORT) {
  // Public hosting: ek hi HTTP port, 0.0.0.0 par (platform khud HTTPS deta hai).
  httpServer.listen(HOST_PORT, "0.0.0.0", () => {
    console.log("App chal rahi hai, port " + HOST_PORT);
  });
} else {
  // Local mode: bilkul v6 jaisa.
  httpServer.listen(PORT, () => {
    console.log("App chal rahi hai: http://localhost:" + PORT);
  });
  httpsServer.listen(HTTPS_PORT, () => {
    const lan = getLanIPs();
    console.log("Phone se live ke liye: https://" + (lan[0] || "localhost") + ":" + HTTPS_PORT);
    if (lan.length > 1) {
      lan.slice(1).forEach((ip) => console.log("  ya: https://" + ip + ":" + HTTPS_PORT));
    }
  });
}
