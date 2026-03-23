//! kagenti-portal — dynamic node onboarding for kagenti service mesh
//!
//! GET  /                     — landing page
//! POST /register             — register node, assign VPN IP, return config
//! GET  /node/:id             — per-node page with downloads + configs
//! GET  /node/:id/wg.conf     — WireGuard config download
//! GET  /downloads/:file      — serve binaries

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};

const SUBNET: &str = "10.100.0";
const SERVER_PORT: u16 = 51820;
const SERVER_ENDPOINT: &str = "192.168.68.62";
const SERVER_PUB: &str = "ad1Pj+qvyjoJr2DJ8/zTcNvuve2+QtBDT1dZs2EUvgs=";
const PORTAL_PORT: u16 = 8201;
// IPs .1 = server, .2+ = nodes
const FIRST_NODE_IP: u8 = 2;

#[derive(Serialize, Deserialize, Clone)]
struct Node {
    id: String,
    name: String,
    platform: String, // windows, android, macos, linux
    ip: String,
    wg_private_key: String,
    wg_public_key: String,
    preshared_key: String,
    registered_at: u64,
}

#[derive(Deserialize)]
struct RegisterReq {
    name: String,
    platform: String,
}

type Db = Arc<Mutex<Registry>>;

struct Registry {
    nodes: HashMap<String, Node>,
    next_ip: u8,
    db_path: String,
}

impl Registry {
    fn load(path: &str) -> Self {
        let nodes: HashMap<String, Node> = std::fs::read_to_string(path)
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default();
        let max_ip = nodes.values()
            .filter_map(|n| n.ip.rsplit('.').next()?.parse::<u8>().ok())
            .max()
            .unwrap_or(FIRST_NODE_IP - 1);
        Registry { nodes, next_ip: max_ip + 1, db_path: path.into() }
    }

    fn save(&self) {
        let _ = std::fs::write(&self.db_path, serde_json::to_string_pretty(&self.nodes).unwrap());
    }

    fn register(&mut self, name: String, platform: String) -> Node {
        let id = hex::encode(&Sha256::digest(format!("{}:{}:{}", name, platform, self.next_ip).as_bytes())[..8]);
        let ip = format!("{}.{}", SUBNET, self.next_ip);
        self.next_ip += 1;

        // Derive deterministic keys from id (placeholder — real deploy uses wg genkey)
        let priv_hash = hex::encode(Sha256::digest(format!("priv:{}", id).as_bytes()));
        let pub_hash = hex::encode(Sha256::digest(format!("pub:{}", id).as_bytes()));
        let psk_hash = hex::encode(Sha256::digest(format!("psk:{}", id).as_bytes()));

        let node = Node {
            id: id.clone(),
            name,
            platform,
            ip,
            wg_private_key: base64_encode(&priv_hash),
            wg_public_key: base64_encode(&pub_hash),
            preshared_key: base64_encode(&psk_hash),
            registered_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH).unwrap().as_secs(),
        };
        self.nodes.insert(id, node.clone());
        self.save();
        node
    }
}

fn base64_encode(hex_str: &str) -> String {
    // Take first 32 bytes of hex, encode as base64-like for WG compat
    let bytes: Vec<u8> = (0..32).map(|i| {
        u8::from_str_radix(&hex_str[i*2..i*2+2], 16).unwrap_or(0)
    }).collect();
    use std::io::Write;
    let mut out = Vec::new();
    let _ = write!(out, "{}", base64_raw(&bytes));
    String::from_utf8(out).unwrap()
}

fn base64_raw(data: &[u8]) -> String {
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = match chunk.len() {
            3 => [chunk[0], chunk[1], chunk[2]],
            2 => [chunk[0], chunk[1], 0],
            _ => [chunk[0], 0, 0],
        };
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        out.push(CHARS[(n >> 18 & 63) as usize] as char);
        out.push(CHARS[(n >> 12 & 63) as usize] as char);
        if chunk.len() > 1 { out.push(CHARS[(n >> 6 & 63) as usize] as char); } else { out.push('='); }
        if chunk.len() > 2 { out.push(CHARS[(n & 63) as usize] as char); } else { out.push('='); }
    }
    out
}

#[tokio::main]
async fn main() {
    let db_dir = format!("{}/.kagenti/portal", std::env::var("HOME").unwrap_or_default());
    std::fs::create_dir_all(&db_dir).ok();
    let db_path = format!("{}/nodes.json", db_dir);
    let db: Db = Arc::new(Mutex::new(Registry::load(&db_path)));

    let downloads = std::env::var("DOWNLOADS_DIR")
        .unwrap_or_else(|_| format!("{}/03-march/23/node-onboard/downloads", std::env::var("HOME").unwrap_or_default()));

    let app = Router::new()
        .route("/", get(index))
        .route("/register", post(register))
        .route("/node/{id}", get(node_page))
        .route("/node/{id}/wg.conf", get(node_wg_conf))
        .route("/nodes", get(list_nodes))
        .route("/downloads/{file}", get(serve_download))
        .with_state(db);

    let app = app.layer(axum::Extension(downloads));

    let addr = format!("0.0.0.0:{}", PORTAL_PORT);
    eprintln!("kagenti-portal on http://{}", addr);
    let listener = tokio::net::TcpListener::bind(&addr).await.unwrap();
    axum::serve(listener, app).await.unwrap();
}

async fn serve_download(
    Path(file): Path<String>,
    axum::Extension(dir): axum::Extension<String>,
) -> Response {
    let full = format!("{}/{}", dir, file);
    match tokio::fs::read(&full).await {
        Ok(data) => {
            let ct = if file.ends_with(".exe") { "application/octet-stream" }
                else if file.ends_with(".apk") { "application/vnd.android.package-archive" }
                else { "application/octet-stream" };
            Response::builder()
                .header("content-type", ct)
                .header("content-disposition", format!("attachment; filename=\"{}\"", file))
                .body(axum::body::Body::from(data)).unwrap()
        }
        Err(_) => Response::builder()
            .status(404)
            .body(axum::body::Body::from("not found")).unwrap(),
    }
}

async fn index() -> Html<String> {
    Html(format!(r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>kagenti portal</title>
<style>
body{{font-family:system-ui;background:#0d1117;color:#c9d1d9;max-width:600px;margin:2rem auto;padding:0 1rem}}
h1{{color:#58a6ff}}
input,select,button{{padding:.5rem;margin:.25rem 0;border-radius:4px;border:1px solid #30363d;background:#161b22;color:#c9d1d9;font-size:1rem}}
button{{background:#238636;border:none;color:#fff;cursor:pointer;font-weight:600;padding:.5rem 1.5rem}}
button:hover{{background:#2ea043}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.5rem;margin:1rem 0}}
a{{color:#58a6ff}}
</style></head><body>
<h1>kagenti portal</h1>
<p>Register your device to join the kagenti service mesh.</p>
<div class="card">
<h3>Register Node</h3>
<form id="f">
<input name="name" placeholder="node name" required style="width:100%"><br>
<select name="platform" style="width:100%">
<option value="windows">Windows</option>
<option value="android">Android</option>
<option value="macos">macOS</option>
<option value="linux">Linux</option>
</select><br>
<button type="submit">Register</button>
</form>
<div id="r"></div>
</div>
<div class="card"><h3>Existing Nodes</h3><div id="n">loading...</div></div>
<script>
document.getElementById('f').onsubmit=async e=>{{
  e.preventDefault();
  let d=new FormData(e.target);
  let r=await fetch('/register',{{method:'POST',headers:{{'content-type':'application/json'}},body:JSON.stringify({{name:d.get('name'),platform:d.get('platform')}})}}); 
  let j=await r.json();
  document.getElementById('r').innerHTML='<p>Registered! <a href="/node/'+j.id+'">Go to node page →</a></p>';
  loadNodes();
}};
async function loadNodes(){{let r=await fetch('/nodes');let j=await r.json();document.getElementById('n').innerHTML=j.map(n=>'<div><a href="/node/'+n.id+'">'+n.name+'</a> ('+n.platform+') '+n.ip+'</div>').join('')||'none'}}
loadNodes();
</script></body></html>"#))
}

async fn register(State(db): State<Db>, Json(req): Json<RegisterReq>) -> Json<Node> {
    let node = db.lock().unwrap().register(req.name, req.platform);
    Json(node)
}

async fn list_nodes(State(db): State<Db>) -> Json<Vec<Node>> {
    let db = db.lock().unwrap();
    let mut nodes: Vec<Node> = db.nodes.values().cloned().collect();
    nodes.sort_by_key(|n| n.registered_at);
    Json(nodes)
}

async fn node_page(State(db): State<Db>, Path(id): Path<String>) -> Result<Html<String>, StatusCode> {
    let db = db.lock().unwrap();
    let node = db.nodes.get(&id).ok_or(StatusCode::NOT_FOUND)?;

    let downloads = match node.platform.as_str() {
        "windows" => r#"<a class="btn" href="/downloads/moltis.exe">moltis.exe</a>
            <a class="btn" href="https://github.com/nicnocquee/rustdesk/releases/latest">MCP Desk</a>
            <a class="btn" href="https://github.com/asciinema/asciinema/releases/latest">asciinema</a>"#,
        "android" => r#"<a class="btn" href="https://play.google.com/store/apps/details?id=com.wireguard.android">WireGuard</a>
            <a class="btn" href="https://github.com/nicnocquee/rustdesk/releases/latest">MCP Desk</a>"#,
        "macos" => r#"<a class="btn" href="/downloads/moltis">moltis</a>
            <a class="btn" href="https://github.com/nicnocquee/rustdesk/releases/latest">MCP Desk</a>
            <a class="btn" href="https://github.com/asciinema/asciinema/releases/latest">asciinema</a>"#,
        _ => r#"<a class="btn" href="/downloads/moltis">moltis</a>"#,
    };

    Ok(Html(format!(r#"<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>{name} — kagenti</title>
<style>
body{{font-family:system-ui;background:#0d1117;color:#c9d1d9;max-width:600px;margin:2rem auto;padding:0 1rem}}
h1{{color:#58a6ff}}
.card{{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1.5rem;margin:1rem 0}}
.btn{{display:inline-block;background:#238636;color:#fff;padding:.5rem 1rem;border-radius:6px;text-decoration:none;font-weight:600;margin:.25rem}}
.btn:hover{{background:#2ea043}}
pre{{background:#0d1117;padding:1rem;border-radius:6px;overflow-x:auto;font-size:.85rem}}
.grid{{display:grid;grid-template-columns:1fr 1fr;gap:.5rem}}
.grid div{{background:#0d1117;padding:.5rem;border-radius:4px}}
.grid label{{color:#8b949e;font-size:.75rem;display:block}}
.grid span{{color:#58a6ff;font-family:monospace}}
a{{color:#58a6ff}}
</style></head><body>
<p><a href="/">← portal</a></p>
<h1>{name}</h1>
<p>{platform} node · {ip}</p>

<div class="card"><h3>VPN Config</h3>
<a class="btn" href="/node/{id}/wg.conf">Download wg-kagenti.conf</a>
<div class="grid" style="margin-top:1rem">
<div><label>VPN IP</label><span>{ip}</span></div>
<div><label>Server</label><span>{endpoint}:{port}</span></div>
</div></div>

<div class="card"><h3>Downloads</h3>{downloads}</div>

<div class="card"><h3>Verify</h3><pre>ping {server_ip}</pre></div>
</body></html>"#,
        name = node.name,
        platform = node.platform,
        ip = node.ip,
        id = node.id,
        endpoint = SERVER_ENDPOINT,
        port = SERVER_PORT,
        server_ip = format!("{}.1", SUBNET),
        downloads = downloads,
    )))
}

async fn node_wg_conf(State(db): State<Db>, Path(id): Path<String>) -> Result<Response, StatusCode> {
    let db = db.lock().unwrap();
    let node = db.nodes.get(&id).ok_or(StatusCode::NOT_FOUND)?;

    let conf = format!("[Interface]\nPrivateKey = {}\nAddress = {}/24\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = {}\nPresharedKey = {}\nEndpoint = {}:{}\nAllowedIPs = {}.0/24\nPersistentKeepalive = 25\n",
        node.wg_private_key, node.ip, SERVER_PUB, node.preshared_key,
        SERVER_ENDPOINT, SERVER_PORT, SUBNET);

    Ok(Response::builder()
        .header("content-type", "text/plain")
        .header("content-disposition", "attachment; filename=\"wg-kagenti.conf\"")
        .body(axum::body::Body::from(conf)).unwrap())
}
