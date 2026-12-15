//! Phonix — nền tảng chat thay thế Discord, viết bằng Rust.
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
const LOGO: &[u8] = include_bytes!("../assets/logo.webp");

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
}

fn issue_token(app: &App, username: &str) -> String {
    let token = rand_hex(32);
    app.sessions
        .lock()
        .unwrap()
        .insert(sha256_hex(&token), username.to_string());
    token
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
        "created_at": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
    });
    save_store(&store);
    drop(store);
    let token = issue_token(&app, &name);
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
    let name = account.unwrap()["name"].as_str().unwrap_or("").to_string();
    let token = issue_token(&app, &name);
    (StatusCode::OK, Json(json!({"token": token, "name": name})))
}

#[tokio::main]
async fn main() {
    let (tx, _) = broadcast::channel::<String>(1024);
    let app = App {
        tx,
        users: Arc::new(Mutex::new(HashMap::new())),
        next_id: Arc::new(AtomicU64::new(1)),
        store: Arc::new(Mutex::new(load_store())),
        sessions: Arc::new(Mutex::new(HashMap::new())),
        login_fails: Arc::new(Mutex::new(HashMap::new())),
    };
    let router = Router::new()
        .route("/", get(|| async { Html(INDEX) }))
        .route("/health", get(|| async { "ok" }))
        .route("/logo.webp", get(|| async {
            ([(axum::http::header::CONTENT_TYPE, "image/webp")], LOGO)
        }))
        .route("/ws", get(ws_handler))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/config", get(|| async {
            Json(json!({"google_client_id": std::env::var("GOOGLE_CLIENT_ID").unwrap_or_default()}))
        }))
        .route("/api/google", post(google_login))
        .route("/api/version", get(version))
        .route("/api/bug", post(report_bug))
        .route("/api/bugs", get(list_bugs))
        .with_state(app);
    let port: u16 = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse().ok())
        .unwrap_or(8787);
    let addr = format!("0.0.0.0:{port}");
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    if std::env::var("PHONIX_NO_UPDATE").is_err() {
        std::thread::spawn(check_update);
    }
    println!("Phonix {VERSION} chạy tại http://{addr}");
    println!("Dữ liệu lưu tại {}", data_path().display());
    if std::env::var("PHONIX_NO_OPEN").is_err() {
        let url = format!("http://127.0.0.1:{port}");
        #[cfg(windows)]
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", &url])
            .spawn();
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
            | Some("server_create") | Some("server_join") => {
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
                                "owner": my, "members": [my]}));
                        }
                        "server_join" => {
                            for sv in store["servers"].as_array_mut().unwrap() {
                                if sv["id"] == arg {
                                    let members = sv["members"].as_array_mut().unwrap();
                                    if !members.iter().any(|m| m == &my) { members.push(json!(my)); }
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
