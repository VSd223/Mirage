package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"

	"mirage/core"
)

type panelBuildReq struct {
	DirectOnly     bool            `json:"direct_only"`
	DirectDPI      core.DirectDPIConfig `json:"direct_dpi"`
	ServerIP       string          `json:"server_ip"`
	LocalListen    string          `json:"local_listen"`
	EnableUDP      bool            `json:"enable_udp"`
	UDPPort        string          `json:"udp_port"`
	UDPExtraPorts  string          `json:"udp_extra_ports"`
	HopSeconds     int             `json:"hop_seconds"`
	UDPPersona     string          `json:"udp_persona"`
	UDPSNI         string          `json:"udp_sni"`
	BrutalMbps     uint64          `json:"brutal_mbps"`
	EnableHTTP     bool            `json:"enable_http"`
	HTTPPort       string          `json:"http_port"`
	HTTPPreWarm    int             `json:"http_pre_warm"`
	HTTPRotate     uint64          `json:"http_rotate"`
	EnableTCP      bool            `json:"enable_tcp"`
	TCPPort        string          `json:"tcp_port"`
	MirrorDest     string          `json:"mirror_dest"`
	Fingerprint    string          `json:"fingerprint"`
	RaceDelayMs    int             `json:"race_delay_ms"`
	Padding        bool            `json:"padding"`
	PaddingFrames  int             `json:"padding_frames"`
	Routes         []core.SNIRoute `json:"routes"`
	SaveToDisk     bool            `json:"save_to_disk"`
}

type panelBuildResp struct {
	ServerJSON string `json:"server_json"`
	ClientJSON string `json:"client_json"`
	ShareLink  string `json:"share_link"`
	SavedMsg   string `json:"saved_msg"`
}

func runPanel(listenAddr string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(panelHTML))
	})
	mux.HandleFunc("/api/build", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST only", http.StatusMethodNotAllowed)
			return
		}
		var req panelBuildReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if req.LocalListen == "" {
			req.LocalListen = "127.0.0.1:10899"
		}

		if req.DirectOnly {
			req.DirectDPI.Enabled = true
			cli := core.ClientConfig{
				ListenAddr: req.LocalListen,
				DirectDPI:  &req.DirectDPI,
			}
			cBytes, _ := json.MarshalIndent(cli, "", "  ")
			link, _ := core.EncodeShareLink(cli)
			savedMsg := ""
			if req.SaveToDisk {
				_ = os.WriteFile("client.custom.json", cBytes, 0600)
				savedMsg = "Сохранено в client.custom.json (Сервер не требуется!)"
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(panelBuildResp{
				ServerJSON: "// Режим ByeDPI Direct: сервер (VPS) не требуется!",
				ClientJSON: string(cBytes),
				ShareLink:  link,
				SavedMsg:   savedMsg,
			})
			return
		}

		if req.ServerIP == "" {
			req.ServerIP = "YOUR_SERVER_IP"
		}

		id, priv, pub, sid, psk := generateKeys()

		srv := core.ServerConfig{
			UUID:       id,
			BrutalMbps: req.BrutalMbps,
			Padding:    req.Padding,
		}
		cli := core.ClientConfig{
			ListenAddr:      req.LocalListen,
			UUID:            id,
			Fingerprint:     req.Fingerprint,
			RaceDelayMs:     req.RaceDelayMs,
			PaddingFrames:   req.PaddingFrames,
			Padding:         req.Padding,
			HTTPRotateEvery: req.HTTPRotate,
			HTTPPreWarm:     req.HTTPPreWarm,
		}

		var extraListens []string
		var hopAddrs []string
		for _, p := range strings.Split(req.UDPExtraPorts, ",") {
			p = strings.TrimSpace(p)
			if p == "" {
				continue
			}
			p = strings.TrimPrefix(p, ":")
			extraListens = append(extraListens, ":"+p)
			hopAddrs = append(hopAddrs, req.ServerIP+":"+p)
		}

		if req.EnableUDP {
			up := strings.TrimPrefix(strings.TrimSpace(req.UDPPort), ":")
			if up == "" {
				up = "8443"
			}
			srv.UDPListen = ":" + up
			srv.UDPExtraListens = extraListens
			srv.PSK = psk

			cli.UDPServerAddr = req.ServerIP + ":" + up
			cli.HopAddrs = hopAddrs
			cli.HopSeconds = req.HopSeconds
			cli.SNI = req.UDPSNI
			cli.PSK = psk
			cli.UDPPersona = req.UDPPersona
			cli.BrutalMbps = req.BrutalMbps
			cli.UDPInsecure = true
		}

		if req.EnableTCP {
			tp := strings.TrimPrefix(strings.TrimSpace(req.TCPPort), ":")
			if tp == "" {
				tp = "8443"
			}
			srv.TCPListen = ":" + tp
			srv.PrivateKey = priv
			srv.ShortIDs = []string{sid}
			srv.MirrorDest = req.MirrorDest
			srv.ServerNames = []string{req.UDPSNI}

			cli.TCPServerAddr = req.ServerIP + ":" + tp
			cli.PublicKey = pub
			cli.ShortID = sid
		}

		if req.EnableHTTP {
			hp := strings.TrimPrefix(strings.TrimSpace(req.HTTPPort), ":")
			if hp == "" {
				hp = "2083"
			}
			srv.HTTPListen = ":" + hp
			cli.HTTPServerAddr = req.ServerIP + ":" + hp
			cli.HTTPInsecure = true
			cli.HTTPRoutes = req.Routes
		}

		sBytes, _ := json.MarshalIndent(srv, "", "  ")
		cBytes, _ := json.MarshalIndent(cli, "", "  ")
		link, _ := core.EncodeShareLink(cli)

		savedMsg := ""
		if req.SaveToDisk {
			_ = os.WriteFile("server.custom.json", sBytes, 0600)
			_ = os.WriteFile("client.custom.json", cBytes, 0600)
			savedMsg = "Сохранено в server.custom.json и client.custom.json"
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(panelBuildResp{
			ServerJSON: string(sBytes),
			ClientJSON: string(cBytes),
			ShareLink:  link,
			SavedMsg:   savedMsg,
		})
	})

	fmt.Printf("[MIRAGE Panel] Конструктор протокола запущен: http://%s\n", listenAddr)
	log.Fatal(http.ListenAndServe(listenAddr, mux))
}

const panelHTML = `<!DOCTYPE html>
<html lang="ru">
<head>
<meta charset="utf-8">
<title>MIRAGE v1 — Конструктор протокола</title>
<style>
  :root { --bg:#0d1117; --card:#161b22; --border:#30363d; --accent:#58a6ff; --green:#3fb950; --text:#e6edf3; --muted:#8b949e; }
  * { box-sizing:border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
  body { background:var(--bg); color:var(--text); margin:0; padding:24px; }
  .wrap { max-width:1100px; margin:0 auto; }
  h1 { margin:0 0 6px; font-size:24px; color:var(--accent); }
  .sub { color:var(--muted); margin-bottom:20px; font-size:14px; }
  .grid { display:grid; grid-template-columns:1fr 1fr; gap:16px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:10px; padding:16px; margin-bottom:16px; }
  .card h2 { margin:0 0 12px; font-size:16px; border-bottom:1px solid var(--border); padding-bottom:8px; }
  label { display:block; font-size:12px; color:var(--muted); margin:8px 0 4px; }
  input, select, textarea { width:100%; background:#0d1117; border:1px solid var(--border); color:var(--text); border-radius:6px; padding:8px 10px; font-size:13px; }
  .row { display:flex; gap:10px; }
  .row > div { flex:1; }
  .chk { display:flex; align-items:center; gap:8px; margin:8px 0; cursor:pointer; color:var(--text); font-size:13px; }
  .chk input { width:auto; }
  .route-box { border:1px dashed var(--border); border-radius:8px; padding:12px; margin-bottom:10px; background:#0b0f14; }
  button { background:var(--accent); color:#0d1117; border:none; border-radius:6px; padding:10px 16px; font-weight:600; cursor:pointer; font-size:13px; }
  button.sec { background:#21262d; color:var(--text); border:1px solid var(--border); }
  button.del { background:#da3633; color:#fff; padding:4px 10px; font-size:12px; float:right; }
  button.green { background:var(--green); color:#0d1117; }
  pre { background:#0b0f14; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; max-height:320px; font-size:12px; }
</style>
</head>
<body>
<div class="wrap">
  <h1>MIRAGE v1 — Конструктор кастомного протокола</h1>
  <div class="sub">Настрой серверный туннель (VPS) или режим без сервера (ByeDPI Direct — прямой пинг без IP хоста)</div>

  <div class="card">
    <div class="row" style="align-items:center">
      <div>
        <label>Режим работы</label>
        <select id="mode_select" onchange="toggleMode()">
          <option value="vps">Серверный туннель (VPS: Phantom-UDP / SplitHTTP / Mirror-TLS)</option>
          <option value="direct">Без сервера — ByeDPI Direct (без IP хоста, прямой пинг)</option>
        </select>
      </div>
      <div><label>Локальный прокси (ПК)</label><input id="local_listen" value="127.0.0.1:10899"></div>
    </div>
  </div>

  <div id="direct_section" class="card" style="display:none">
    <h2>ByeDPI Direct (Без VPS — локальный обход DPI/ТСПУ)</h2>
    <div class="row">
      <div><label>Цепочка стратегий (через запятую, авто-перебор)</label><input id="dpi_strategies" value="tlsrec+split, split, fake_ttl+tlsrec"></div>
      <div><label>Fake SNI для приманки</label><input id="dpi_fake_sni" value="vk.com"></div>
    </div>
    <div class="row">
      <div><label>Split позиция (0 = середина SNI)</label><input id="dpi_split_pos" type="number" value="0"></div>
      <div><label>Split пауза (мс)</label><input id="dpi_split_delay" type="number" value="2"></div>
      <div><label>TLSRec срез (0 = середина SNI)</label><input id="dpi_tlsrec_split" type="number" value="0"></div>
      <div><label>Fake TTL</label><input id="dpi_fake_ttl" type="number" value="3"></div>
    </div>
    <div class="row">
      <div><label class="chk"><input type="checkbox" id="dpi_mod_http" checked> HTTP Mod (Host &rarr; hOsT)</label></div>
      <div><label class="chk"><input type="checkbox" id="dpi_block_quic" checked> Блокировать QUIC (перевод в TCP+TLS)</label></div>
    </div>
  </div>

  <div id="vps_section">
  <div class="grid">
    <div class="card">
      <h2>1. Основные параметры и Хост</h2>
      <div class="row">
        <div><label>IP / Домен сервера (VPS)</label><input id="server_ip" value="YOUR_SERVER_IP"></div>
        <div><label>Happy Eyeballs задержка (мс)</label><input id="race_delay_ms" type="number" value="300"></div>
      </div>
      <div class="row">
        <div><label>TLS Fingerprint (uTLS)</label>
          <select id="fingerprint">
            <option value="chrome106">chrome106 (без ECH, макс. совместимость)</option>
            <option value="random">random (ротация браузеров)</option>
            <option value="firefox">firefox</option>
            <option value="safari">safari</option>
            <option value="ios">ios</option>
          </select>
        </div>
      </div>
      <div class="row">
        <div><label class="chk"><input type="checkbox" id="padding" checked> Адаптивный паддинг первых фреймов</label></div>
        <div><label>Кол-во фреймов паддинга</label><input id="padding_frames" type="number" value="6"></div>
      </div>
    </div>

    <div class="card">
      <h2>2. Phantom-UDP и Mirror-TLS</h2>
      <label class="chk"><input type="checkbox" id="enable_udp" checked> Включить Phantom-UDP (QUIC / VoIP + Polymorph)</label>
      <div class="row">
        <div><label>Основной UDP порт</label><input id="udp_port" value="8443"></div>
        <div><label>Port Hopping порты (через запятую)</label><input id="udp_extra_ports" value="2053, 2083, 2087, 2096"></div>
      </div>
      <div class="row">
        <div><label>UDP Персона</label>
          <select id="udp_persona">
            <option value="quic">quic (1-RTT короткий заголовок)</option>
            <option value="voip">voip (RTP/SRTP Opus звонок)</option>
          </select>
        </div>
        <div><label>Прыжок порта (сек)</label><input id="hop_seconds" type="number" value="20"></div>
        <div><label>Brutal (Мбит/с)</label><input id="brutal_mbps" type="number" value="250"></div>
      </div>
      <label>UDP Внутренний SNI</label><input id="udp_sni" value="calls.vk.com">
      <hr style="border-color:var(--border);margin:12px 0">
      <label class="chk"><input type="checkbox" id="enable_tcp" checked> Включить Mirror-TLS (TCP)</label>
      <div class="row">
        <div><label>TCP порт</label><input id="tcp_port" value="8443"></div>
        <div><label>Зеркало при зондировании</label><input id="mirror_dest" value="www.microsoft.com:443"></div>
      </div>
    </div>
  </div>

  <div class="card">
    <h2>3. SplitHTTP (GET + POST) — Мульти-SNI, Пути и Заголовки</h2>
    <div class="row" style="margin-bottom:10px">
      <div><label class="chk"><input type="checkbox" id="enable_http" checked> Включить SplitHTTP (HTTP/2)</label></div>
      <div><label>HTTP/2 порт</label><input id="http_port" value="2083"></div>
      <div><label>Pre-Warm пул (0мс старт)</label><input id="http_pre_warm" type="number" value="2"></div>
      <div><label>Ротация коннекта (каждые N)</label><input id="http_rotate" type="number" value="16"></div>
    </div>
    <div id="routes"></div>
    <button class="sec" onclick="addRoute()">+ Добавить SNI маршрут</button>
  </div>
  </div>

  <div class="card">
    <div class="row" style="align-items:center">
      <label class="chk"><input type="checkbox" id="save_to_disk" checked> Сохранить в server.custom.json и client.custom.json</label>
      <button class="green" onclick="buildConfigs()">Сгенерировать конфиги и mirage:// ссылку</button>
    </div>
    <div id="status" style="color:var(--green);margin-top:8px;font-size:13px"></div>
    <label>Портативная ссылка (mirage://)</label>
    <input id="share_link" readonly>
    <div class="grid" style="margin-top:12px">
      <div><label>server.json</label><pre id="out_server"></pre></div>
      <div><label>client.json</label><pre id="out_client"></pre></div>
    </div>
  </div>
</div>

<script>
let routes = [
  { sni: "", host: "translate.yandex.ru", get_paths: ["/api/v1/tr.json/translate", "/api/v1/tr.json/getLangs"], post_paths: ["/api/v1/tr.json/detect"], query: "srv=tr-text&lang=en-ru", user_agent: "", harvest_url: "https://translate.yandex.ru/", headers: {"X-Requested-With":"XMLHttpRequest"} },
  { sni: "", host: "strm.yandex.ru", get_paths: ["/media/hls/seg_1080p.m4s"], post_paths: ["/api/v1/qoe"], query: "v=2&fmt=m4s", user_agent: "", harvest_url: "", headers: {} }
];

function renderRoutes() {
  const el = document.getElementById("routes");
  el.innerHTML = "";
  routes.forEach((r, i) => {
    const hdrStr = Object.entries(r.headers || {}).map(([k,v]) => k+": "+v).join("\n");
    el.innerHTML += '<div class="route-box">' +
      '<button class="del" onclick="routes.splice('+i+',1);renderRoutes()">Удалить</button>' +
      '<b>Маршрут #' + (i+1) + '</b>' +
      '<div class="row">' +
        '<div><label>TLS SNI (пусто = без внешнего SNI)</label><input value="'+r.sni+'" onchange="routes['+i+'].sni=this.value"></div>' +
        '<div><label>HTTP Host / Origin / Referer</label><input value="'+r.host+'" onchange="routes['+i+'].host=this.value"></div>' +
        '<div><label>Query параметры</label><input value="'+(r.query||'')+'" onchange="routes['+i+'].query=this.value"></div>' +
      '</div>' +
      '<div class="row">' +
        '<div><label>GET пути (через запятую)</label><input value="'+r.get_paths.join(", ")+'" onchange="routes['+i+'].get_paths=this.value.split(\',\').map(s=>s.trim()).filter(Boolean)"></div>' +
        '<div><label>POST пути (через запятую)</label><input value="'+r.post_paths.join(", ")+'" onchange="routes['+i+'].post_paths=this.value.split(\',\').map(s=>s.trim()).filter(Boolean)"></div>' +
      '</div>' +
      '<div class="row">' +
        '<div><label>Harvest URL (авто-парсинг ссылок)</label><input value="'+(r.harvest_url||'')+'" onchange="routes['+i+'].harvest_url=this.value"></div>' +
        '<div><label>Кастомные заголовки (Key: Value построчно)</label><textarea rows="2" onchange="parseHdr('+i+', this.value)">'+hdrStr+'</textarea></div>' +
      '</div>' +
    '</div>';
  });
}

function parseHdr(i, txt) {
  const m = {};
  txt.split("\n").forEach(line => {
    const idx = line.indexOf(":");
    if (idx > 0) m[line.slice(0, idx).trim()] = line.slice(idx+1).trim();
  });
  routes[i].headers = m;
}

function addRoute() {
  routes.push({ sni: "", host: "mirror.yandex.ru", get_paths: ["/releases/ubuntu-24.04.2.iso.part"], post_paths: ["/api/v1/ack"], query: "arch=amd64", user_agent: "", harvest_url: "", headers: {} });
  renderRoutes();
}

function toggleMode() {
  const isDirect = document.getElementById("mode_select").value === "direct";
  document.getElementById("direct_section").style.display = isDirect ? "block" : "none";
  document.getElementById("vps_section").style.display = isDirect ? "none" : "block";
}

async function buildConfigs() {
  const isDirect = document.getElementById("mode_select").value === "direct";
  const body = {
    direct_only: isDirect,
    direct_dpi: {
      enabled: isDirect,
      strategies: document.getElementById("dpi_strategies").value.split(",").map(s=>s.trim()).filter(Boolean),
      split_pos: parseInt(document.getElementById("dpi_split_pos").value || "0"),
      split_delay_ms: parseInt(document.getElementById("dpi_split_delay").value || "2"),
      tlsrec_split: parseInt(document.getElementById("dpi_tlsrec_split").value || "0"),
      fake_ttl: parseInt(document.getElementById("dpi_fake_ttl").value || "3"),
      fake_sni: document.getElementById("dpi_fake_sni").value,
      mod_http: document.getElementById("dpi_mod_http").checked,
      block_quic: document.getElementById("dpi_block_quic").checked
    },
    server_ip: document.getElementById("server_ip").value,
    local_listen: document.getElementById("local_listen").value,
    enable_udp: document.getElementById("enable_udp").checked,
    udp_port: document.getElementById("udp_port").value,
    udp_extra_ports: document.getElementById("udp_extra_ports").value,
    hop_seconds: parseInt(document.getElementById("hop_seconds").value || "20"),
    udp_persona: document.getElementById("udp_persona").value,
    udp_sni: document.getElementById("udp_sni").value,
    brutal_mbps: parseInt(document.getElementById("brutal_mbps").value || "200"),
    enable_http: document.getElementById("enable_http").checked,
    http_port: document.getElementById("http_port").value,
    http_pre_warm: parseInt(document.getElementById("http_pre_warm").value || "2"),
    http_rotate: parseInt(document.getElementById("http_rotate").value || "16"),
    enable_tcp: document.getElementById("enable_tcp").checked,
    tcp_port: document.getElementById("tcp_port").value,
    mirror_dest: document.getElementById("mirror_dest").value,
    fingerprint: document.getElementById("fingerprint").value,
    race_delay_ms: parseInt(document.getElementById("race_delay_ms").value || "300"),
    padding: document.getElementById("padding").checked,
    padding_frames: parseInt(document.getElementById("padding_frames").value || "6"),
    routes: routes,
    save_to_disk: document.getElementById("save_to_disk").checked
  };
  const res = await fetch("/api/build", { method:"POST", headers:{"Content-Type":"application/json"}, body:JSON.stringify(body) });
  const data = await res.json();
  document.getElementById("out_server").textContent = data.server_json;
  document.getElementById("out_client").textContent = data.client_json;
  document.getElementById("share_link").value = data.share_link;
  document.getElementById("status").textContent = data.saved_msg || "Сгенерировано!";
}

renderRoutes();
</script>
</body>
</html>`
