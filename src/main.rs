#![cfg_attr(windows, windows_subsystem = "windows")]
//! Phonix — nền tảng nhắn tin nhẹ, viết bằng Rust.
//! Một binary duy nhất: HTTP + WebSocket realtime + tín hiệu gọi WebRTC.
//! Không database ngoài, không framework JS nặng: client là HTML/CSS/JS thuần nhúng trong binary.

use axum::{
    extract::{
        ws::{Message, WebSocket, WebSocketUpgrade},
        State,
    },
    http::StatusCode,
    response::{Html, IntoResponse},
    routing::{get, post},
    Json, Router,
};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
};
use tokio::sync::broadcast;

const INDEX: &str = include_str!("../static/index.html");
const LOGO: &[u8] = include_bytes!("../assets/logo.svg");

#[derive(Clone)]
struct App {
    tx: broadcast::Sender<String>,
    users: Arc<Mutex<HashMap<u64, Value>>>,
    next_id: Arc<AtomicU64>,
    store: Arc<Mutex<Value>>,
    sessions: Arc<Mutex<HashMap<String, String>>>, // sha256(token) -> username
    login_fails: Arc<Mutex<HashMap<String, (u32, u64)>>>,
}

fn data_path() -> std::path::PathBuf {
    if let Ok(p) = std::env::var("PHONIX_DATA") {
        return p.into();
    }
    #[cfg(windows)]
    let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".into());
    #[cfg(not(windows))]
    let base = std::env::var("HOME").unwrap_or_else(|_| ".".into()) + "/.local/share";
    let dir = std::path::PathBuf::from(base).join("Phonix");
    let _ = std::fs::create_dir_all(&dir);
    dir.join("phonix-data.json")
}

fn load_store() -> Value {
    std::fs::read_to_string(data_path())
        .ok()
        .and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
        .unwrap_or_else(|| json!({"accounts": {}, "messages": []}))
}

fn save_store(store: &Value) {
    let path = data_path();
    let tmp = path.with_extension("json.tmp");
    if std::fs::write(&tmp, store.to_string()).is_ok() {
        let _ = std::fs::rename(&tmp, &path);
    }
}

fn rand_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("rng");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_hex(text: &str) -> String {
    Sha256::digest(text.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[derive(Deserialize)]
struct AuthReq {
    username: String,
    password: String,
    #[serde(default)]
    color: Option<String>,
    #[serde(default)]
    frame: Option<String>,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    device: Option<String>,
}

fn issue_token(app: &App, username: &str) -> String {
    let token = rand_hex(32);
    let hash = sha256_hex(&token);
    app.sessions
        .lock()
        .unwrap()
        .insert(hash.clone(), username.to_string());
    // Lưu phiên xuống đĩa: đăng nhập một lần trên thiết bị, mở lại app không hỏi nữa.
    let mut store = app.store.lock().unwrap();
    if store.get("sessions").is_none() {
        store["sessions"] = json!({});
    }
    store["sessions"][&hash] = json!(username);
    save_store(&store);
    token
}

#[derive(serde::Deserialize)]
struct SearchQ { q: Option<String> }

/// Tìm tài khoản theo tên trong toàn bộ hệ thống, kể cả người đang offline.
async fn search_users(State(app): State<App>, axum::extract::Query(q): axum::extract::Query<SearchQ>)
    -> impl IntoResponse {
    let needle = q.q.unwrap_or_default().trim().to_lowercase();
    let store = app.store.lock().unwrap();
    let mut out = Vec::new();
    if let Some(accounts) = store["accounts"].as_object() {
        for acc in accounts.values() {
            let name = acc["name"].as_str().unwrap_or("");
            if needle.is_empty() || name.to_lowercase().contains(&needle) {
                out.push(json!({
                    "name": name,
                    "color": acc["color"].as_str().unwrap_or("#5865f2"),
                    "frame": acc["frame"].as_str().unwrap_or("none"),
                    "avatar": acc["avatar"].as_str().unwrap_or(""),
                    "banner": acc["banner"].as_str().unwrap_or(""),
                    "created_at": acc["created_at"].as_i64().unwrap_or(0),
                }));
            }
            if out.len() >= 30 { break; }
        }
    }
    Json(json!({"users": out}))
}

async fn register(State(app): State<App>, Json(req): Json<AuthReq>) -> impl IntoResponse {
    let name = req.username.trim().to_string();
    if name.len() < 3 || name.len() > 24 || req.password.len() < 8 {
        return (StatusCode::BAD_REQUEST,
                Json(json!({"error": "Tên 3-24 ký tự, mật khẩu tối thiểu 8 ký tự."})));
    }
    let mut store = app.store.lock().unwrap();
    if store["accounts"].get(&name.to_lowercase()).is_some() {
        return (StatusCode::CONFLICT, Json(json!({"error": "Tên này đã có người dùng."})));
    }
    let salt = SaltString::encode_b64(&rand_hex(16).into_bytes()).unwrap();
    let hash = Argon2::default()
        .hash_password(req.password.as_bytes(), &salt)
        .unwrap()
        .to_string();
    store["accounts"][name.to_lowercase()] = json!({
        "name": name, "hash": hash,
        "color": req.color.unwrap_or_else(|| "#5865f2".into()),
        "frame": req.frame.unwrap_or_else(|| "none".into()),
        "banner": "#2b2d31",
        "email": req.email.clone().unwrap_or_default(),
        "created_at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    });
    save_store(&store);
    drop(store);
    let email = req.email.clone().unwrap_or_default();
    if !email.is_empty() && std::env::var("SMTP_HOST").is_ok() {
        let code = format!("{:06}", rand_code());
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        {
            let mut store = app.store.lock().unwrap();
            let key = name.to_lowercase();
            store["accounts"][&key]["verify_hash"] = json!(sha256_hex(&code));
            store["accounts"][&key]["verify_exp"] = json!(now + 600);
            save_store(&store);
        }
        let display = name.clone();
        tokio::spawn(async move { send_verify_mail(&email, &display, &code).await });
        return (StatusCode::OK, Json(json!({"need_code": true,
            "message": "Đã gửi mã xác minh về email của bạn."})));
    }
    let token = issue_token(&app, &name);
    (StatusCode::OK, Json(json!({"token": token, "name": name})))
}

fn rand_code() -> u32 {
    let mut b = [0u8; 4];
    let _ = getrandom::fill(&mut b);
    100000 + (u32::from_le_bytes(b) % 900000)
}

fn verify_mail_html(name: &str, code: &str) -> String {
    format!(r#"<!DOCTYPE html><html><body style="margin:0;background:#1e1f22;font-family:Segoe UI,Arial,sans-serif">
<table width="100%" cellpadding="0" cellspacing="0"><tr><td align="center" style="padding:40px 16px">
<table width="520" cellpadding="0" cellspacing="0" style="background:#2b2d31;border-radius:16px;overflow:hidden">
<tr><td style="background:linear-gradient(135deg,#1a1b2e,#2b1d16);padding:36px;text-align:center">
<div style="font-size:34px;font-weight:700;color:#fff;letter-spacing:.5px">Phonix</div>
<div style="color:#b5bac1;font-size:14px;margin-top:6px">Nhẹ, gọn, tối giản</div></td></tr>
<tr><td style="padding:36px;color:#dbdee1">
<p style="margin:0 0 12px;font-size:16px">Chào {name},</p>
<p style="margin:0 0 24px;line-height:1.6;color:#b5bac1">Ai đó vừa đăng nhập vào tài khoản Phonix của bạn. Nhập mã dưới đây để xác minh đó là bạn. Mã có hiệu lực trong 10 phút.</p>
<div style="background:#1e1f22;border:1px solid #3f4248;border-radius:12px;padding:22px;text-align:center">
<span style="font-size:38px;font-weight:700;letter-spacing:12px;color:#e8913a">{code}</span></div>
<p style="margin:24px 0 0;line-height:1.6;color:#949ba4;font-size:13px">Không phải bạn? Đổi mật khẩu ngay và đừng chia sẻ mã này với bất kỳ ai. Đội Phonix không bao giờ hỏi mã xác minh của bạn.</p>
</td></tr>
<tr><td style="padding:20px 36px;border-top:1px solid #3f4248;color:#949ba4;font-size:12px">
Phonix được phát triển và làm bởi Quang Huy</td></tr>
</table></td></tr></table></body></html>"#)
}

async fn send_verify_mail(email: &str, name: &str, code: &str) {
    use lettre::{message::header::ContentType, AsyncSmtpTransport, AsyncTransport,
                 Message, Tokio1Executor};
    let host = std::env::var("SMTP_HOST").unwrap_or_default();
    let user = std::env::var("SMTP_USER").unwrap_or_default();
    let pass = std::env::var("SMTP_PASS").unwrap_or_default();
    let from = std::env::var("SMTP_FROM").unwrap_or_else(|_| user.clone());
    let Ok(mail) = Message::builder()
        .from(format!("Phonix <{from}>").parse().unwrap())
        .to(email.parse().unwrap())
        .subject(format!("{code} là mã xác minh Phonix của bạn"))
        .header(ContentType::TEXT_HTML)
        .body(verify_mail_html(name, code)) else { return };
    let mut builder = AsyncSmtpTransport::<Tokio1Executor>::relay(&host).unwrap();
    if !user.is_empty() {
        builder = builder.credentials(lettre::transport::smtp::authentication::Credentials::new(user, pass));
    }
    let _ = builder.build().send(mail).await;
}

async fn verify_code(State(app): State<App>, Json(req): Json<AuthReq>) -> impl IntoResponse {
    let key = req.username.trim().to_lowercase();
    let code = req.code.clone().unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let account = {
        let store = app.store.lock().unwrap();
        store["accounts"].get(&key).cloned()
    };
    let ok = account.as_ref().is_some_and(|a| {
        a["verify_hash"].as_str() == Some(sha256_hex(code.trim()).as_str())
            && a["verify_exp"].as_u64().unwrap_or(0) > now
    });
    if !ok {
        return (StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Mã xác minh sai hoặc đã hết hạn."})));
    }
    {
        let mut store = app.store.lock().unwrap();
        store["accounts"][&key]["verify_hash"] = json!("");
        store["accounts"][&key]["verify_exp"] = json!(0);
        let device = req.device.clone().unwrap_or_default();
        if !device.is_empty() {
            if store["accounts"][&key].get("trusted_devices").is_none() {
                store["accounts"][&key]["trusted_devices"] = json!([]);
            }
            let list = store["accounts"][&key]["trusted_devices"].as_array_mut().unwrap();
            if !list.iter().any(|d| d.as_str() == Some(device.as_str())) {
                list.push(json!(device));
            }
        }
        save_store(&store);
    }
    let name = account.unwrap()["name"].as_str().unwrap_or("").to_string();
    let token = issue_token(&app, &key);
    (StatusCode::OK, Json(json!({"token": token, "name": name})))
}

async fn google_login(State(app): State<App>, Json(req): Json<serde_json::Value>) -> impl IntoResponse {
    let client_id = std::env::var("GOOGLE_CLIENT_ID").unwrap_or_default();
    if client_id.is_empty() {
        return (StatusCode::NOT_IMPLEMENTED,
                Json(json!({"error": "Máy chủ chưa bật đăng nhập Google."})));
    }
    let credential = req["credential"].as_str().unwrap_or("").to_string();
    let info = tokio::task::spawn_blocking(move || {
        ureq::get(&format!("https://oauth2.googleapis.com/tokeninfo?id_token={credential}"))
            .call().ok()?.into_string().ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok())
    }).await.ok().flatten();
    let Some(info) = info.filter(|i| i["aud"].as_str() == Some(client_id.as_str())
        && i["email_verified"].as_str() == Some("true")) else {
        return (StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Đăng nhập Google không hợp lệ."})));
    };
    let email = info["email"].as_str().unwrap_or("").to_lowercase();
    let key = format!("google:{email}");
    let display = info["name"].as_str().unwrap_or("").trim().to_string();
    let display = if display.is_empty() {
        email.split('@').next().unwrap_or("user").to_string()
    } else { display.chars().take(24).collect() };
    {
        let mut store = app.store.lock().unwrap();
        if store["accounts"].get(&key).is_none() {
            store["accounts"][&key] = json!({
                "name": display, "hash": "", "color": "#5865f2", "frame": "none",
                "banner": "#2b2d31",
                "created_at": std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
            });
            save_store(&store);
        }
    }
    let token = issue_token(&app, &key);
    (StatusCode::OK, Json(json!({"token": token, "name": display})))
}

async fn login(State(app): State<App>, Json(req): Json<AuthReq>) -> impl IntoResponse {
    let key = req.username.trim().to_lowercase();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    {
        let fails = app.login_fails.lock().unwrap();
        if let Some((n, until)) = fails.get(&key) {
            if *n >= 5 && now < *until {
                return (StatusCode::TOO_MANY_REQUESTS,
                        Json(json!({"error": "Sai quá nhiều lần. Đợi 5 phút rồi thử lại."})));
            }
        }
    }
    let account = {
        let store = app.store.lock().unwrap();
        store["accounts"].get(&key).cloned()
    };
    let ok = account.as_ref().is_some_and(|a| {
        let hash = a["hash"].as_str().unwrap_or("");
        PasswordHash::new(hash).is_ok_and(|h| {
            Argon2::default()
                .verify_password(req.password.as_bytes(), &h)
                .is_ok()
        })
    });
    if !ok {
        let mut fails = app.login_fails.lock().unwrap();
        let e = fails.entry(key).or_insert((0, 0));
        e.0 += 1;
        if e.0 >= 5 {
            e.1 = now + 300;
            e.0 = 0;
        }
        return (StatusCode::UNAUTHORIZED,
                Json(json!({"error": "Sai tên đăng nhập hoặc mật khẩu."})));
    }
    app.login_fails.lock().unwrap().remove(&key);
    let email = account.as_ref()
        .and_then(|a| a["email"].as_str()).unwrap_or("").to_string();
    let device = req.device.clone().unwrap_or_default();
    let trusted = account.as_ref()
        .and_then(|a| a["trusted_devices"].as_array())
        .is_some_and(|list| list.iter().any(|d| d.as_str() == Some(device.as_str())));
    if !email.is_empty() && std::env::var("SMTP_HOST").is_ok() && !trusted {
        let code = format!("{:06}", rand_code());
        {
            let mut store = app.store.lock().unwrap();
            store["accounts"][&key]["verify_hash"] = json!(sha256_hex(&code));
            store["accounts"][&key]["verify_exp"] = json!(now + 600);
            save_store(&store);
        }
        let name = account.as_ref().unwrap()["name"].as_str().unwrap_or("").to_string();
        tokio::spawn(async move { send_verify_mail(&email, &name, &code).await });
        return (StatusCode::OK, Json(json!({"need_code": true,
            "message": "Thiết bị mới. Đã gửi mã xác minh về email của bạn."})));
    }
    let name = account.unwrap()["name"].as_str().unwrap_or("").to_string();
    let token = issue_token(&app, &name);
    (StatusCode::OK, Json(json!({"token": token, "name": name})))
}

#[cfg(windows)]
fn desktop_shortcut() {
    // Lần đầu chạy exe: tạo icon Phonix ngoài Desktop, bấm vào là mở app.
    if let Ok(exe) = std::env::current_exe() {
        let dir = exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();
        let ico = dir.join("phonix.ico");
        let _ = std::fs::write(&ico, include_bytes!("../assets/phonix.ico"));
        let script = format!(
            "$d=[Environment]::GetFolderPath('Desktop');$l=Join-Path $d 'Phonix.lnk';             $w=New-Object -ComObject WScript.Shell;$s=$w.CreateShortcut($l);             $s.TargetPath='{}';$s.WorkingDirectory='{}';$s.IconLocation='{}';             $s.Description='Phonix';$s.Save()",
            exe.display(), dir.display(), ico.display()
        );
        let _ = std::process::Command::new("powershell")
            .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
            .spawn();
    }
}

#[tokio::main]
async fn main() {
    #[cfg(windows)]
    desktop_shortcut();
    let (tx, _) = broadcast::channel::<String>(1024);
    let app = App {
        tx,
        users: Arc::new(Mutex::new(HashMap::new())),
        next_id: Arc::new(AtomicU64::new(1)),
        store: Arc::new(Mutex::new(load_store())),
        sessions: Arc::new(Mutex::new(HashMap::new())), // nạp từ đĩa ngay dưới
        login_fails: Arc::new(Mutex::new(HashMap::new())),
    };
    {
        let store = app.store.lock().unwrap();
        if let Some(saved) = store["sessions"].as_object() {
            let mut sessions = app.sessions.lock().unwrap();
            for (hash, user) in saved {
                if let Some(u) = user.as_str() {
                    sessions.insert(hash.clone(), u.to_string());
                }
            }
        }
    }
    let router = Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route("/health", get(|| async { "ok" }))
        .route("/logo.svg", get(|| async {
            ([(axum::http::header::CONTENT_TYPE, "image/svg+xml")], LOGO)
        }))
        .route("/ws", get(ws_handler))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/config", get(|| async {
            Json(json!({"google_client_id": std::env::var("GOOGLE_CLIENT_ID").unwrap_or_default()}))
        }))
        .route("/api/google", post(google_login))
        .route("/api/verify", post(verify_code))
        .route("/api/version", get(version))
        .route("/api/search", get(search_users))
        .route("/api/bug", post(report_bug))
        .route("/api/bugs", get(list_bugs))
        .with_state(app);
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    let mut listener = None;
    let mut port = port;
    for _ in 0..20 {
        match tokio::net::TcpListener::bind(format!("0.0.0.0:{port}")).await {
            Ok(l) => { listener = Some(l); break; }
            Err(_) => port += 1,
        }
    }
    let listener = listener.expect("Không tìm được cổng trống cho Phonix");
    let addr = format!("0.0.0.0:{port}");
    if std::env::var("PHONIX_NO_UPDATE").is_err() {
        std::thread::spawn(check_update);
    }
    println!("Phonix {VERSION} chạy tại http://{addr}");
    println!("Dữ liệu lưu tại {}", data_path().display());
    if std::env::var("PHONIX_NO_OPEN").is_err() {
        let url = format!("http://127.0.0.1:{port}");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            let edge = [
                r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
                r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            ];
            let mut opened = false;
            for path in edge {
                if std::path::Path::new(path).exists() {
                    opened = std::process::Command::new(path)
                        .args([&format!("--app={url}"), "--window-size=1280,800"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .spawn()
                        .is_ok();
                    if opened { break; }
                }
            }
            if !opened {
                let _ = std::process::Command::new("cmd")
                    .args(["/C", "start", "", &url])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }
        #[cfg(target_os = "macos")]
        let _ = std::process::Command::new("open").arg(&url).spawn();
        #[cfg(all(unix, not(target_os = "macos")))]
        let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
    }
    axum::serve(listener, router).await.unwrap();
}

async fn ws_handler(ws: WebSocketUpgrade, State(app): State<App>) -> impl IntoResponse {
    ws.on_upgrade(move |socket| handle_socket(socket, app))
}

fn broadcast(app: &App, value: Value) {
    let _ = app.tx.send(value.to_string());
}

fn presence(app: &App) {
    let users: Vec<Value> = app.users.lock().unwrap().values().cloned().collect();
    broadcast(app, json!({"type": "presence", "users": users}));
}

async fn handle_socket(socket: WebSocket, app: App) {
    let id = app.next_id.fetch_add(1, Ordering::Relaxed);
    let (mut sender, mut receiver) = socket.split();
    let mut rx = app.tx.subscribe();
    let _ = sender
        .send(Message::Text(json!({"type": "hello", "id": id}).to_string()))
        .await;

    let send_task = tokio::spawn(async move {
        while let Ok(text) = rx.recv().await {
            if sender.send(Message::Text(text)).await.is_err() {
                break;
            }
        }
    });

    let mut me: Option<Value> = None;
    while let Some(Ok(Message::Text(text))) = receiver.next().await {
        let Ok(mut msg) = serde_json::from_str::<Value>(&text) else {
            continue;
        };
        match msg.get("type").and_then(Value::as_str) {
            Some("join") => {
                let token = msg.get("token").and_then(Value::as_str).unwrap_or("");
                let username = app
                    .sessions
                    .lock()
                    .unwrap()
                    .get(&sha256_hex(token))
                    .cloned();
                let Some(username) = username else {
                    broadcast(&app, json!({"type": "auth_error", "to": id}));
                    continue;
                };
                let account = {
                    let store = app.store.lock().unwrap();
                    store["accounts"]
                        .get(&username.to_lowercase())
                        .cloned()
                        .unwrap_or(json!({}))
                };
                let user = json!({
                    "id": id,
                    "name": account["name"].as_str().unwrap_or(&username),
                    "color": account["color"].as_str().unwrap_or("#5865f2"),
                    "frame": account["frame"].as_str().unwrap_or("none"),
                    "banner": account["banner"].as_str().unwrap_or("#2b2d31"),
                    "created_at": account["created_at"].as_u64().unwrap_or(0),
                    "status": "online",
                });
                me = Some(user.clone());
                app.users.lock().unwrap().insert(id, user);
                presence(&app);
                let history = {
                    let store = app.store.lock().unwrap();
                    store["messages"].clone()
                };
                broadcast(&app, json!({"type": "history", "to": id, "messages": history}));
            }
            Some("chat") => {
                if let Some(user) = &me {
                    let chan = msg.get("channel").and_then(Value::as_str).unwrap_or("");
                    if let Some(sid) = chan.split(':').next().filter(|p| p.starts_with('s')) {
                        let banned = {
                            let store = app.store.lock().unwrap();
                            store["servers"].as_array().is_some_and(|list| list.iter().any(|sv|
                                sv["id"] == sid && sv["banned"].as_array().is_some_and(|b|
                                    b.iter().any(|x| x == &user["name"]))))
                        };
                        if banned { continue; }
                        let silenced = {
                            let store = app.store.lock().unwrap();
                            store["servers"].as_array().is_some_and(|list| list.iter().any(|sv| {
                                if sv["id"] != sid { return false; }
                                let is_admin = sv["owner"] == user["name"]
                                    || sv["roles"][user["name"].as_str().unwrap_or("")].as_str() == Some("admin");
                                if is_admin { return false; }
                                let muted = sv["muted"].as_array().is_some_and(|b|
                                    b.iter().any(|x| x == &user["name"]));
                                let chan_name = chan.split(':').nth(1).unwrap_or("");
                                let locked = sv["locked"].as_array().is_some_and(|b|
                                    b.iter().any(|x| x == chan_name));
                                muted || locked
                            }))
                        };
                        if silenced { continue; }
                    }
                    let record = json!({
                        "from": user,
                        "channel": msg.get("channel").and_then(Value::as_str).unwrap_or("chung"),
                        "text": msg.get("text").and_then(Value::as_str).unwrap_or(""),
                        "ts": msg.get("ts").cloned().unwrap_or(json!(0)),
                    });
                    {
                        let mut store = app.store.lock().unwrap();
                        if let Some(list) = store["messages"].as_array_mut() {
                            list.push(record);
                            let excess = list.len().saturating_sub(500);
                            list.drain(..excess);
                        }
                        save_store(&store);
                    }
                    broadcast(
                        &app,
                        json!({
                            "type": "chat",
                            "from": user,
                            "channel": msg.get("channel").and_then(Value::as_str).unwrap_or("chung"),
                            "text": msg.get("text").and_then(Value::as_str).unwrap_or(""),
                            "ts": msg.get("ts").cloned().unwrap_or(json!(0)),
                        }),
                    );
                }
            }
            // Tín hiệu gọi thoại/video WebRTC: chuyển tiếp nguyên gói, kèm người gửi.
            Some("signal") => {
                msg["from"] = json!(id);
                if let Some(user) = &me {
                    msg["fromName"] = user["name"].clone();
                }
                broadcast(&app, msg);
            }
            Some("social") | Some("friend_add") | Some("friend_accept")
            | Some("server_create") | Some("server_join") | Some("server_role")
            | Some("server_ban") | Some("update_profile") | Some("channel_create")
            | Some("server_rename") | Some("msg_edit") | Some("msg_delete")
            | Some("msg_react") | Some("msg_pin") | Some("channel_delete")
            | Some("server_avatar") | Some("server_rules") | Some("role_create")
            | Some("member_mute") | Some("channel_lock") | Some("member_kick") => {
                if let Some(user) = &me {
                    let my = user["name"].as_str().unwrap_or("").to_string();
                    let kind = msg.get("type").and_then(Value::as_str).unwrap_or("");
                    let arg = msg.get("name").and_then(Value::as_str).unwrap_or("").trim().to_string();
                    let mut store = app.store.lock().unwrap();
                    if store.get("servers").is_none() { store["servers"] = json!([]); }
                    if store.get("friends").is_none() { store["friends"] = json!([]); }
                    match kind {
                        "friend_add" if !arg.is_empty() && arg != my => {
                            let exists = store["friends"].as_array().unwrap().iter().any(|f|
                                (f["from"] == my && f["to"] == arg) || (f["from"] == arg && f["to"] == my));
                            if !exists {
                                store["friends"].as_array_mut().unwrap()
                                    .push(json!({"from": my, "to": arg, "status": "pending"}));
                            }
                        }
                        "friend_accept" => {
                            for f in store["friends"].as_array_mut().unwrap() {
                                if f["from"] == arg && f["to"] == my { f["status"] = json!("accepted"); }
                            }
                        }
                        "server_create" if !arg.is_empty() => {
                            let sid = format!("s{}", std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH).unwrap().as_millis());
                            store["servers"].as_array_mut().unwrap().push(json!({
                                "id": sid, "name": arg.chars().take(32).collect::<String>(),
                                "owner": my, "members": [my], "roles": {my.clone(): "admin"}}));
                        }
                        "server_join" => {
                            for sv in store["servers"].as_array_mut().unwrap() {
                                if sv["id"] == arg {
                                    let members = sv["members"].as_array_mut().unwrap();
                                    if !members.iter().any(|m| m == &my) { members.push(json!(my)); }
                                }
                            }
                        }
                        "server_role" => {
                            // arg dạng "serverId|username|admin" hoặc "...|member".
                            // Chỉ chủ máy chủ hoặc admin mới set role được.
                            let parts: Vec<&str> = arg.split('|').collect();
                            if parts.len() == 3 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] == parts[0] {
                                        let is_owner = sv["owner"] == my;
                                        let is_admin = sv["roles"][&my].as_str() == Some("admin");
                                        if is_owner || is_admin {
                                            if sv.get("roles").is_none() { sv["roles"] = json!({}); }
                                            sv["roles"][parts[1]] = json!(parts[2]);
                                        }
                                    }
                                }
                            }
                        }
                        "server_ban" => {
                            let parts: Vec<&str> = arg.split('|').collect();
                            if parts.len() == 2 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] == parts[0] {
                                        let can = sv["owner"] == my
                                            || sv["roles"][&my].as_str() == Some("admin");
                                        if can && sv["owner"] != parts[1] {
                                            if sv.get("banned").is_none() { sv["banned"] = json!([]); }
                                            let banned = sv["banned"].as_array_mut().unwrap();
                                            if !banned.iter().any(|b| b == parts[1]) {
                                                banned.push(json!(parts[1]));
                                            }
                                            sv["members"].as_array_mut().unwrap()
                                                .retain(|m| m != parts[1]);
                                        }
                                    }
                                }
                            }
                        }
                        "update_profile" => {
                            // arg dạng JSON {color, frame, banner}
                            if let Ok(p) = serde_json::from_str::<Value>(&arg) {
                                let key = my.to_lowercase();
                                for field in ["color", "frame", "banner", "avatar"] {
                                    if let Some(v) = p[field].as_str() {
                                        store["accounts"][&key][field] = json!(v);
                                    }
                                }
                            }
                        }
                        "channel_create" => {
                            let parts: Vec<&str> = arg.splitn(2, '|').collect();
                            if parts.len() == 2 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] == parts[0]
                                        && sv["members"].as_array().is_some_and(|m| m.iter().any(|x| x == &my)) {
                                        if sv.get("channels").is_none() {
                                            sv["channels"] = json!(["chung"]);
                                        }
                                        let name = parts[1].trim().to_lowercase().replace(' ', "-");
                                        if !name.is_empty()
                                            && !sv["channels"].as_array().unwrap().iter().any(|c| c == &name) {
                                            sv["channels"].as_array_mut().unwrap().push(json!(name));
                                        }
                                    }
                                }
                            }
                        }
                        "channel_delete" => {
                            let parts: Vec<&str> = arg.splitn(2, '|').collect();
                            if parts.len() == 2 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] == parts[0]
                                        && (sv["owner"] == my || sv["roles"][&my].as_str() == Some("admin")) {
                                        if let Some(chs) = sv["channels"].as_array_mut() {
                                            chs.retain(|c| c != parts[1]);
                                        }
                                    }
                                }
                            }
                        }
                        "server_avatar" => {
                            let parts: Vec<&str> = arg.splitn(2, '|').collect();
                            if parts.len() == 2 && parts[1].len() < 400_000 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] == parts[0]
                                        && (sv["owner"] == my || sv["roles"][&my].as_str() == Some("admin")) {
                                        sv["avatar"] = json!(parts[1]);
                                    }
                                }
                            }
                        }
                        "server_rules" | "role_create" | "member_mute"
                        | "channel_lock" | "member_kick" => {
                            let parts: Vec<&str> = arg.splitn(2, '|').collect();
                            if parts.len() == 2 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] != parts[0] { continue; }
                                    let can = sv["owner"] == my
                                        || sv["roles"][&my].as_str() == Some("admin");
                                    if !can { continue; }
                                    match kind {
                                        "server_rules" => { sv["rules"] = json!(parts[1]); }
                                        "role_create" => {
                                            if sv.get("custom_roles").is_none() {
                                                sv["custom_roles"] = json!([]);
                                            }
                                            let name = parts[1].trim();
                                            if !name.is_empty() {
                                                sv["custom_roles"].as_array_mut().unwrap()
                                                    .push(json!({"name": name, "color": "#e8913a"}));
                                            }
                                        }
                                        "member_mute" => {
                                            if sv.get("muted").is_none() { sv["muted"] = json!([]); }
                                            let list = sv["muted"].as_array_mut().unwrap();
                                            if list.iter().any(|x| x == parts[1]) {
                                                list.retain(|x| x != parts[1]);
                                            } else {
                                                list.push(json!(parts[1]));
                                            }
                                        }
                                        "channel_lock" => {
                                            if sv.get("locked").is_none() { sv["locked"] = json!([]); }
                                            let list = sv["locked"].as_array_mut().unwrap();
                                            if list.iter().any(|x| x == parts[1]) {
                                                list.retain(|x| x != parts[1]);
                                            } else {
                                                list.push(json!(parts[1]));
                                            }
                                        }
                                        "member_kick" => {
                                            if sv["owner"] != parts[1] {
                                                sv["members"].as_array_mut().unwrap()
                                                    .retain(|m| m != parts[1]);
                                            }
                                        }
                                        _ => {}
                                    }
                                }
                            }
                        }
                        "server_rename" => {
                            let parts: Vec<&str> = arg.splitn(2, '|').collect();
                            if parts.len() == 2 {
                                for sv in store["servers"].as_array_mut().unwrap() {
                                    if sv["id"] == parts[0] && sv["owner"] == my {
                                        sv["name"] = json!(parts[1].trim());
                                    }
                                }
                            }
                        }
                        "msg_edit" | "msg_delete" | "msg_react" | "msg_pin" => {
                            let parts: Vec<&str> = arg.splitn(2, '|').collect();
                            let ts: i64 = parts[0].parse().unwrap_or(0);
                            if let Some(list) = store["messages"].as_array_mut() {
                                for m in list.iter_mut() {
                                    if m["ts"].as_i64() == Some(ts) {
                                        match kind {
                                            "msg_edit" if m["name"] == my && parts.len() == 2 => {
                                                m["text"] = json!(parts[1]); m["edited"] = json!(true);
                                            }
                                            "msg_delete" if m["name"] == my => {
                                                m["text"] = json!("Tin nhắn đã bị xoá");
                                                m["deleted"] = json!(true);
                                            }
                                            "msg_react" => {
                                                if m.get("reactions").is_none() { m["reactions"] = json!({}); }
                                                let r = m["reactions"]["❤"].as_i64().unwrap_or(0);
                                                m["reactions"]["❤"] = json!(r + 1);
                                            }
                                            "msg_pin" => { m["pinned"] = json!(true); }
                                            _ => {}
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                    save_store(&store);
                    // Gửi trạng thái xã hội cho mọi người, client tự lọc theo tên mình.
                    let servers = store["servers"].clone();
                    let friends = store["friends"].clone();
                    drop(store);
                    broadcast(&app, json!({"type": "social", "servers": servers, "friends": friends}));
                }
            }
            Some("report") => {
                // Báo cáo tin nhắn: hệ thống chấm điểm theo ngữ cảnh, KHÔNG tự ban.
                // Chỉ gắn cờ + đưa vào hàng chờ người thật duyệt, tránh ban nhầm kiểu quét tự động.
                let text = msg.get("text").and_then(Value::as_str).unwrap_or("");
                let reason = msg.get("reason").and_then(Value::as_str).unwrap_or("khac");
                let (score, verdict) = moderate(text, reason);
                broadcast(
                    &app,
                    json!({
                        "type": "report_result",
                        "to": id,
                        "score": score,
                        "verdict": verdict,
                        "action": if score >= 80 { "flagged_for_review" }
                                  else if score >= 45 { "watching" }
                                  else { "no_violation" },
                    }),
                );
            }
            Some("typing") => {
                if let Some(user) = &me {
                    broadcast(&app, json!({"type": "typing", "from": user["name"]}));
                }
            }
            _ => {}
        }
    }

    app.users.lock().unwrap().remove(&id);
    presence(&app);
    send_task.abort();
}

/// Chấm điểm vi phạm 0-100 theo nhiều tín hiệu, không dựa một từ khóa duy nhất.
/// Triết lý: thà đưa người thật duyệt còn hơn ban nhầm người vô tội.
fn moderate(text: &str, reason: &str) -> (u32, &'static str) {
    let t = text.to_lowercase();
    let mut score: i32 = 0;
    // Tín hiệu nặng: đe dọa, lừa đảo, link độc, spam số điện thoại/tài khoản
    let severe = ["giết", "đâm chết", "chuyển khoản ngay", "trúng thưởng",
                  "nhận quà miễn phí", "bit.ly", "tinyurl", "mật khẩu của bạn",
                  "mã otp", "gửi mã xác nhận"];
    let mild = ["ngu", "đần", "cút", "biến đi", "đồ rác"];
    for w in severe {
        if t.contains(w) {
            score += 45;
        }
    }
    for w in mild {
        if t.contains(w) {
            score += 12;
        }
    }
    // Spam: lặp ký tự, toàn chữ hoa, quá nhiều link
    if t.matches("http").count() >= 3 {
        score += 25;
    }
    let letters: Vec<char> = text.chars().filter(|c| c.is_alphabetic()).collect();
    if letters.len() > 12 {
        let upper = letters.iter().filter(|c| c.is_uppercase()).count();
        if upper * 100 / letters.len() > 80 {
            score += 10;
        }
    }
    // Ngữ cảnh giảm điểm: trích dẫn, đùa bạn bè, phủ định, đang báo cáo lại
    let context_safe = ["đùa thôi", "haha", "không phải", "trích", "nó nói là", "báo cáo"];
    for w in context_safe {
        if t.contains(w) {
            score -= 20;
        }
    }
    // Lý do báo cáo chỉ là tín hiệu phụ, không quyết định một mình
    score += match reason {
        "lua_dao" | "de_doa" => 10,
        "spam" => 5,
        _ => 0,
    };
    let score = score.clamp(0, 100) as u32;
    let verdict = if score >= 80 {
        "Nghi vấn cao: đã gắn cờ, chuyển người thật duyệt. Chưa khóa tài khoản ai cả."
    } else if score >= 45 {
        "Có dấu hiệu cần theo dõi thêm, chưa đủ bằng chứng xử phạt."
    } else {
        "Chưa thấy vi phạm rõ ràng. Hệ thống không xử phạt khi chưa chắc chắn."
    };
    (score, verdict)
}

const VERSION: &str = env!("CARGO_PKG_VERSION");

async fn version() -> impl IntoResponse {
    Json(json!({"version": VERSION, "name": "Phonix"}))
}

#[derive(Deserialize)]
struct BugReq {
    token: String,
    title: String,
    detail: String,
}

/// Báo lỗi cho admin: lưu vào kho dữ liệu, admin xem qua /api/bugs kèm khóa admin.
async fn report_bug(State(app): State<App>, Json(req): Json<BugReq>) -> impl IntoResponse {
    let user = app
        .sessions
        .lock()
        .unwrap()
        .get(&sha256_hex(&req.token))
        .cloned();
    let Some(user) = user else {
        return (StatusCode::UNAUTHORIZED, Json(json!({"error": "Chưa đăng nhập."})));
    };
    if req.title.trim().is_empty() || req.detail.len() > 4000 {
        return (StatusCode::BAD_REQUEST, Json(json!({"error": "Thiếu tiêu đề hoặc nội dung quá dài."})));
    }
    let mut store = app.store.lock().unwrap();
    if store.get("bugs").is_none() {
        store["bugs"] = json!([]);
    }
    store["bugs"].as_array_mut().unwrap().push(json!({
        "user": user, "title": req.title.trim(), "detail": req.detail,
        "version": VERSION,
        "ts": std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        "status": "new",
    }));
    save_store(&store);
    (StatusCode::OK, Json(json!({"ok": true})))
}

async fn list_bugs(
    State(app): State<App>,
    headers: axum::http::HeaderMap,
) -> impl IntoResponse {
    let admin_key = std::env::var("PHONIX_ADMIN_KEY").unwrap_or_default();
    let given = headers
        .get("x-admin-key")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if admin_key.is_empty() || sha256_hex(given) != sha256_hex(&admin_key) {
        return (StatusCode::FORBIDDEN, Json(json!({"error": "Sai khóa admin."})));
    }
    let store = app.store.lock().unwrap();
    (StatusCode::OK, Json(json!({"bugs": store["bugs"].clone()})))
}

/// Tự cập nhật: kiểm tra manifest JSON tại PHONIX_UPDATE_URL
/// (mặc định GitHub Releases của dự án). Manifest: {"version":"0.3.0","url":"...exe","sha256":"..."}
/// Tải bản mới, kiểm SHA-256 khớp mới thay file và khởi động lại.
/// Sai checksum thì hủy, giữ nguyên bản cũ. Không bao giờ chạy file chưa kiểm chứng.
fn check_update() {
    let url = std::env::var("PHONIX_UPDATE_URL").unwrap_or_else(|_| {
        "https://github.com/qhuyyyyyy/Phonix-app/releases/latest/download/update.json".into()
    });
    let Ok(resp) = ureq::get(&url).timeout(std::time::Duration::from_secs(8)).call() else {
        return;
    };
    let Ok(body) = resp.into_string() else { return };
    let Ok(manifest) = serde_json::from_str::<Value>(&body) else { return };
    let new_version = manifest["version"].as_str().unwrap_or("");
    if new_version.is_empty() || new_version == VERSION {
        return;
    }
    let (Some(dl), Some(sha)) = (manifest["url"].as_str(), manifest["sha256"].as_str()) else {
        return;
    };
    println!("Có bản Phonix {new_version}, đang tải cập nhật...");
    let Ok(resp) = ureq::get(dl).timeout(std::time::Duration::from_secs(120)).call() else {
        return;
    };
    let mut bytes = Vec::new();
    use std::io::Read;
    if resp.into_reader().take(64 * 1024 * 1024).read_to_end(&mut bytes).is_err() {
        return;
    }
    let digest = Sha256::digest(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    if digest != sha.to_lowercase() {
        eprintln!("Cập nhật bị hủy: SHA-256 không khớp.");
        return;
    }
    let Ok(exe) = std::env::current_exe() else { return };
    let new_path = exe.with_extension("new.exe");
    let old_path = exe.with_extension("old.exe");
    if std::fs::write(&new_path, &bytes).is_err() {
        return;
    }
    let _ = std::fs::remove_file(&old_path);
    if std::fs::rename(&exe, &old_path).is_err() {
        return;
    }
    if std::fs::rename(&new_path, &exe).is_err() {
        let _ = std::fs::rename(&old_path, &exe);
        return;
    }
    println!("Đã cập nhật Phonix {new_version}. Khởi động lại...");
    let _ = std::process::Command::new(&exe).spawn();
    std::process::exit(0);
}
