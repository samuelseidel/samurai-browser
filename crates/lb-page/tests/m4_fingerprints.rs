//! End-to-end M4 device fingerprint & lazy layout tests over loopback HTTP + V8.
#![cfg(feature = "chrome")]

use std::sync::Arc;

use lb_net::ClientHelloProfile;
use lb_net::fetch::NetContext;
use lb_page::{PageOptions, navigate};
use lb_persona::Persona;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

fn load_chrome_tls() -> Arc<ClientHelloProfile> {
    let profile = ClientHelloProfile::load(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../profiles/tls/chrome_153_linux.json"
    ))
    .expect("load chrome tls profile");
    Arc::new(profile)
}

async fn serve_once(html: &'static str) -> Url {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        if let Ok((mut sock, _)) = listener.accept().await {
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
                html.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        }
    });
    Url::parse(&format!("http://127.0.0.1:{}/", addr.port())).unwrap()
}

async fn run_eval(html: &'static str, persona: Persona, eval: &str) -> Value {
    let url = serve_once(html).await;
    let mut net = NetContext::new(Arc::new(persona), load_chrome_tls()).unwrap();
    let res = navigate(
        &mut net,
        url,
        PageOptions {
            eval_after_load: Some(eval.to_owned()),
            ..PageOptions::default()
        },
    )
    .await
    .unwrap();
    let val = res.eval_result.expect("eval_result").expect("eval ok");
    serde_json::from_str(&val.to_display_string()).expect("valid json from eval")
}

#[tokio::test]
async fn canvas_2d_and_webgl_are_persona_seeded_and_deterministic() {
    let html = r#"<!doctype html><html><body>
      <canvas id="c" width="120" height="40"></canvas>
      <canvas id="g" width="16" height="16"></canvas>
      <script>
        const c = document.getElementById('c');
        const ctx = c.getContext('2d');
        ctx.fillStyle = '#f06d06';
        ctx.fillRect(2, 2, 110, 30);
        ctx.fillStyle = '#112233';
        ctx.font = '14px Arial';
        ctx.fillText('Samurai!', 8, 22);
        ctx.beginPath();
        ctx.arc(95, 20, 10, 0, Math.PI * 2);
        ctx.fill();
        window.__canvasUrl = c.toDataURL();
        window.__imgSum = ctx.getImageData(0, 0, 16, 16).data.reduce((a, b) => a + b, 0);

        const g = document.getElementById('g');
        const gl = g.getContext('webgl');
        const dbg = gl.getExtension('WEBGL_debug_renderer_info');
        gl.clearColor(0.2, 0.4, 0.6, 1.0);
        gl.clear(gl.COLOR_BUFFER_BIT);
        gl.drawArrays(gl.TRIANGLES, 0, 3);
        const px = new Uint8Array(16 * 16 * 4);
        gl.readPixels(0, 0, 16, 16, gl.RGBA, gl.UNSIGNED_BYTE, px);
        window.__glInfo = {
          vendor: gl.getParameter(dbg.UNMASKED_VENDOR_WEBGL),
          renderer: gl.getParameter(dbg.UNMASKED_RENDERER_WEBGL),
          maxTex: gl.getParameter(gl.MAX_TEXTURE_SIZE),
          extCount: gl.getSupportedExtensions().length,
          pxHead: Array.from(px.slice(0, 16)),
        };
      </script>
    </body></html>"#;

    let eval =
        "JSON.stringify({ url: window.__canvasUrl, sum: window.__imgSum, gl: window.__glInfo })";

    let p1 = Persona::default_chrome();
    let mut p2 = Persona::default_chrome();
    p2.seeds.canvas = [0xAA; 16];
    p2.seeds.webgl = [0xBB; 16];

    let a1 = run_eval(html, p1.clone(), eval).await;
    let a2 = run_eval(html, p1, eval).await;
    let b = run_eval(html, p2, eval).await;

    let url_a1 = a1["url"].as_str().unwrap();
    assert!(url_a1.starts_with("data:image/png;base64,iVBOR"));
    assert_eq!(
        url_a1,
        a2["url"].as_str().unwrap(),
        "same seed => identical PNG"
    );
    assert_ne!(
        url_a1,
        b["url"].as_str().unwrap(),
        "different seed => distinct PNG"
    );
    assert!(a1["sum"].as_u64().unwrap() > 0);

    assert_eq!(a1["gl"]["vendor"], "Google Inc. (NVIDIA)");
    assert!(
        a1["gl"]["renderer"]
            .as_str()
            .unwrap()
            .contains("GeForce RTX 3060")
    );
    assert_eq!(a1["gl"]["maxTex"], 16384);
    assert!(a1["gl"]["extCount"].as_u64().unwrap() >= 20);
    assert_eq!(a1["gl"]["pxHead"], a2["gl"]["pxHead"]);
    assert_ne!(a1["gl"]["pxHead"], b["gl"]["pxHead"]);
}

#[tokio::test]
async fn offline_audio_context_renders_deterministic_persona_samples() {
    let html = r#"<!doctype html><html><body>
      <script>
        const ctx = new OfflineAudioContext(1, 2000, 44100);
        const osc = ctx.createOscillator();
        osc.type = 'triangle';
        osc.frequency.setValueAtTime(10000, 0);
        const comp = ctx.createDynamicsCompressor();
        comp.threshold.setValueAtTime(-50, 0);
        comp.knee.setValueAtTime(40, 0);
        comp.ratio.setValueAtTime(12, 0);
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        ctx.startRendering().then((buf) => {
          const data = buf.getChannelData(0);
          let sum = 0;
          for (let i = 500; i < 1500; i++) sum += Math.abs(data[i]);
          window.__audio = {
            len: data.length,
            sum,
            s500: data[500],
            s501: data[501],
          };
        });
      </script>
    </body></html>"#;

    let eval = "JSON.stringify(window.__audio)";
    let p1 = Persona::default_chrome();
    let mut p2 = Persona::default_chrome();
    p2.seeds.audio = [0xCC; 16];

    let a1 = run_eval(html, p1.clone(), eval).await;
    let a2 = run_eval(html, p1, eval).await;
    let b = run_eval(html, p2, eval).await;

    assert_eq!(a1["len"], 2000);
    assert!(
        a1["sum"].as_f64().unwrap() > 0.1,
        "expected non-zero compressed audio energy, got {}",
        a1["sum"]
    );
    assert_eq!(a1, a2, "same audio seed => identical DSP output");
    assert_ne!(
        a1["s500"], b["s500"],
        "different audio seed => distinct DSP sample"
    );
}

#[tokio::test]
async fn lazy_layout_font_metrics_and_persona_env_surfaces_work() {
    let html = r#"<!doctype html><html><head><style>
      #box { display: flex; width: 240px; height: 84px; padding: 10px; }
      #bbox { display: flex; box-sizing: border-box; width: 240px; height: 84px; padding: 10px; }
      #f-arial { font-family: Arial, serif; font-size: 72px; display: inline-block; }
      #f-times { font-family: "Times New Roman", serif; font-size: 72px; display: inline-block; }
      #f-mono  { font-family: "Courier New", monospace; font-size: 72px; display: inline-block; }
    </style></head><body>
      <div id="box"><span>Hello</span></div>
      <div id="bbox"><span>BorderBox</span></div>
      <span id="f-arial">mmmmmmmmmmlli</span>
      <span id="f-times">mmmmmmmmmmlli</span>
      <span id="f-mono">mmmmmmmmmmlli</span>
      <script>
        const pc = new RTCPeerConnection();
        pc.createOffer().then((offer) => {
          window.__sdp = offer.sdp;
          return pc.setLocalDescription(offer);
        });
        pc.onicecandidate = (e) => {
          window.__iceNull = e.candidate === null;
        };
      </script>
    </body></html>"#;

    let mut persona = Persona::default_chrome();
    persona.screen.width = 1440;
    persona.screen.height = 900;
    persona.screen.avail_width = 1440;
    persona.screen.avail_height = 860;
    persona.screen.inner_width = 1440;
    persona.screen.inner_height = 860;
    persona.screen.device_pixel_ratio = 2.0;
    persona.hardware.concurrency = 12;
    persona.hardware.device_memory = 16;
    persona.locale.language = "cs-CZ".into();
    persona.locale.languages = vec!["cs-CZ".into(), "cs".into(), "en".into()];
    persona.locale.timezone = "Europe/Prague".into();
    persona.locale.timezone_offset_minutes = -60;

    let eval = r#"JSON.stringify({
      boxRect: document.getElementById('box').getBoundingClientRect().toJSON(),
      boxOffsetW: document.getElementById('box').offsetWidth,
      bboxOffsetW: document.getElementById('bbox').offsetWidth,
      boxDisplay: getComputedStyle(document.getElementById('box')).display,
      hitBoxId: document.elementFromPoint(5, 5)?.id || null,
      hitSpanTag: document.elementFromPoint(15, 15)?.tagName || null,
      wArial: document.getElementById('f-arial').offsetWidth,
      wTimes: document.getElementById('f-times').offsetWidth,
      wMono: document.getElementById('f-mono').offsetWidth,
      screenW: screen.width,
      innerW: window.innerWidth,
      dpr: window.devicePixelRatio,
      cores: navigator.hardwareConcurrency,
      mem: navigator.deviceMemory,
      webdriver: navigator.webdriver,
      lang: navigator.language,
      mm1024: matchMedia('(min-width: 1024px)').matches,
      mm1600: matchMedia('(min-width: 1600px)').matches,
      tz: Intl.DateTimeFormat().resolvedOptions().timeZone,
      tzOff: new Date().getTimezoneOffset(),
      sdp: window.__sdp,
      iceNull: window.__iceNull,
    })"#;

    let out = run_eval(html, persona, eval).await;
    // CSS default is content-box (240 + 2*10 padding = 260; 84 + 2*10 = 104); border-box stays 240.
    assert_eq!(out["boxOffsetW"], 260);
    assert_eq!(out["boxRect"]["height"], 104.0);
    assert_eq!(out["bboxOffsetW"], 240);
    assert_eq!(out["boxDisplay"], "flex");
    assert_eq!(out["hitBoxId"], "box");
    assert_eq!(out["hitSpanTag"], "SPAN");

    // Distinct font advance tables produce distinct rendered widths
    let w_times = out["wTimes"].as_i64().unwrap();
    let w_arial = out["wArial"].as_i64().unwrap();
    let w_mono = out["wMono"].as_i64().unwrap();
    assert!(
        w_times < w_arial && w_arial < w_mono,
        "expected Times ({w_times}) < Arial ({w_arial}) < Courier ({w_mono})"
    );

    assert_eq!(out["screenW"], 1440);
    assert_eq!(out["innerW"], 1440);
    assert_eq!(out["dpr"], 2.0);
    assert_eq!(out["cores"], 12);
    assert_eq!(out["mem"], 16);
    assert_eq!(out["webdriver"], false);
    assert_eq!(out["lang"], "cs-CZ");
    assert_eq!(out["mm1024"], true);
    assert_eq!(out["mm1600"], false);
    assert_eq!(out["tz"], "Europe/Prague");
    assert_eq!(out["tzOff"], -60);
    assert!(out["sdp"].as_str().unwrap().contains("0.0.0.0"));
    assert_eq!(out["iceNull"], true);
}
