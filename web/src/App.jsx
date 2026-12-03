import { useEffect, useRef, useState } from "react";

const API_KEY = import.meta.env.VITE_API_KEY || "";

const LEVEL = {
  danger: { label: "Nguy hiểm", icon: "⛔", cls: "bg-red-600 text-white" },
  caution: { label: "Cần cẩn trọng", icon: "⚠️", cls: "bg-amber-500 text-black" },
  likely_safe: { label: "Có vẻ an toàn", icon: "✅", cls: "bg-emerald-600 text-white" },
  insufficient: { label: "Chưa đủ thông tin", icon: "❔", cls: "bg-slate-500 text-white" },
};

const STAGE_VI = {
  ingest: "Đọc tin nhắn, đường link và ảnh…",
  url_intel: "Tra danh sách lừa đảo và tên miền chính thức…",
  claims: "Xác định người gửi tự xưng và yêu cầu…",
  findings: "Đối chiếu người gửi với địa chỉ thật…",
};

const EXAMPLE_LABELS = ["Tin giao hàng", "Tin báo khóa tài khoản", "Tin xin mã OTP", "Tin có link ngân hàng"];

const EXAMPLES = [
  "[Giao Hàng Nhanh] Đơn hàng của bạn bị giữ do sai địa chỉ. Vui lòng cập nhật và thanh toán phí giao lại 15.000đ tại ghn-giaohang.top/pay trong 24h.",
  "Vietcombank thông báo: tài khoản của quý khách sẽ bị tạm khoá. Xác thực tài khoản ngay tại https://secure-update24.online/login",
  "Chào bạn, mình là nhân viên MoMo, bạn đọc giúp mình mã OTP vừa gửi về máy để hoàn tiền nhé",
  "Vietcombank: Quý khách tuyệt đối không cung cấp mã OTP cho bất kỳ ai. Chi tiết tại https://vietcombank.com.vn",
];

// Never render anything that looks like a link as a clickable element; defang it in text too.
// Only dots that precede a letters-only label (".com", ".xyz", ".vn") are host dots. A dot between digits
// ("500.000đ", "2.350.000đ") is a thousands separator and must stay as typed.
const defangText = (s) =>
  s.replace(/\bhttps?:\/\//gi, (m) => m.replace(/^http/i, "hxxp")).replace(
    /\b([a-z0-9-]+)\.(?=[a-z]{2,}\b)/gi,
    (m, a) => (m.includes("[.]") ? m : `${a}[.]`),
  );

async function fileToDataUrl(file) {
  return new Promise((res, rej) => {
    const r = new FileReader();
    r.onload = () => res(r.result);
    r.onerror = rej;
    r.readAsDataURL(file);
  });
}

async function check(inputs, onStage) {
  const resp = await fetch("/v1/check?stream=true", {
    method: "POST",
    headers: { "content-type": "application/json", ...(API_KEY ? { "x-api-key": API_KEY } : {}) },
    body: JSON.stringify({ session_id: "web", inputs, locale: "vi" }),
  });
  if (!resp.ok) throw new Error((await resp.json().catch(() => ({}))).detail || `Lỗi ${resp.status}`);
  const reader = resp.body.getReader();
  const dec = new TextDecoder();
  let buf = "";
  let verdict = null;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf("\n\n")) >= 0) {
      const chunk = buf.slice(0, i);
      buf = buf.slice(i + 2);
      const ev = /event: (\w+)/.exec(chunk)?.[1];
      const data = chunk.split("\n").find((l) => l.startsWith("data: "))?.slice(6);
      if (ev === "verdict") verdict = JSON.parse(data);
      else if (ev) onStage(ev);
    }
  }
  if (!verdict) throw new Error("Không nhận được kết quả");
  return verdict;
}

function VerdictCard({ v }) {
  const lv = LEVEL[v.risk_level];
  return (
    <div className="verdict-card" data-risk={v.risk_level}>
      <div className="verdict-banner">
        <span className={`rounded-full px-3 py-1 text-sm font-semibold ${lv.cls}`}>
          {lv.icon} {lv.label}
        </span>
        <span className="text-xs text-[var(--ink2)]">điểm rủi ro {Math.round(v.score * 100)}/100</span>
      </div>
      <div className="verdict-body">
        {v.follow_up_question && <p className="font-medium">{v.follow_up_question}</p>}
        {v.evidence.length > 0 && (
          <div>
            <p className="text-xs font-semibold uppercase tracking-wide text-[var(--ink2)] mb-1">Bằng chứng</p>
            <ul className="list-disc pl-5 space-y-1 text-[15px]">
              {v.evidence.map((e, i) => <li key={i}>{e.text_vi}</li>)}
            </ul>
          </div>
        )}
        <div className="verification">
          <p className="text-xs font-semibold uppercase tracking-wide text-[var(--brand)] mb-1">Bạn nên làm gì</p>
          <p className="text-[15px]">{v.verification_step}</p>
        </div>
        {(v.campaign_checked || v.campaign_matches?.length > 0) && (
          <section className="campaign-matches" aria-label="Đối chiếu cộng đồng">
            <h2>Đối chiếu cộng đồng</h2>
            {v.community_reports?.map((report) => (
              <p key={report.defanged_url} className="campaign-match">
                <code>{report.defanged_url}</code> trùng báo cáo đã xác minh trên {report.source}
                {report.verified_at && <> ngày <time dateTime={report.verified_at}>{report.verified_at.slice(0, 10)}</time></>}.
              </p>
            ))}
            {v.campaign_matches?.length > 0 ? (
              <>
                {v.campaign_matches.map((match) => (
                  <div key={match.checked_domain} className="campaign-match">
                    <p><code>{match.checked_domain}</code> có mẫu tên giống {match.related_count} tên miền đã được báo cáo.</p>
                    <ul>
                      {match.related_domains.map((domain) => <li key={domain}><code>{domain}</code></li>)}
                    </ul>
                  </div>
                ))}
                <p className="campaign-note">Mối liên hệ giữa các tên miền vẫn cần xác minh.</p>
              </>
            ) : (
              <p className="campaign-match">Chưa tìm thấy cụm tên miền tương tự trong danh sách đã ghi nhận.</p>
            )}
            {v.campaign_sources?.length > 0 && (
              <p className="campaign-note">Đã tra {v.campaign_sources.join(" và ")}.</p>
            )}
          </section>
        )}
        {v.defanged_urls?.length > 0 && (
          <div className="text-sm">
            <p className="text-xs font-semibold uppercase tracking-wide text-[var(--ink2)] mb-1">Địa chỉ đã phát hiện</p>
            {v.defanged_urls.map((u) => (
              <code key={u} className="block break-all text-[var(--ink2)]">{u}</code>
            ))}
          </div>
        )}
        {v.unverified?.length > 0 && (
          <details className="text-sm text-[var(--ink2)]">
            <summary className="cursor-pointer">Chưa xác minh được ({v.unverified.length})</summary>
            <ul className="list-disc pl-5 mt-1">
              {v.unverified.map((u, i) => <li key={i}>{u}</li>)}
            </ul>
          </details>
        )}
      </div>
    </div>
  );
}

export default function App() {
  const [msgs, setMsgs] = useState([]);
  const [text, setText] = useState("");
  const [img, setImg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState("");
  const endRef = useRef(null);
  const fileRef = useRef(null);

  useEffect(() => {
    if (msgs.length) endRef.current?.scrollIntoView({ behavior: "smooth" });
  }, [msgs, stage]);

  async function send(t = text, image = img) {
    if (busy || (!t.trim() && !image)) return;
    const inputs = [];
    if (t.trim()) inputs.push({ type: "text", value: t.trim() });
    if (image) inputs.push({ type: "image", value: image.data });
    setMsgs((m) => [...m, { who: "me", text: t.trim(), image: image?.data }]);
    setText("");
    setImg(null);
    setBusy(true);
    setStage("ingest");
    try {
      const v = await check(inputs, setStage);
      setMsgs((m) => [...m, { who: "bot", verdict: v }]);
    } catch (e) {
      setMsgs((m) => [...m, { who: "bot", text: `Có lỗi khi kiểm tra: ${e.message}` }]);
    } finally {
      setBusy(false);
      setStage("");
    }
  }

  async function onFile(f) {
    if (!f) return;
    if (f.size > 6 * 1024 * 1024) return alert("Ảnh tối đa 6MB");
    setImg({ name: f.name, data: await fileToDataUrl(f) });
  }

  function onPaste(e) {
    const file = Array.from(e.clipboardData.files).find((item) => item.type.startsWith("image/"));
    if (!file) return;
    e.preventDefault();
    onFile(file);
  }

  return (
    <div className="chat-shell"
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => { e.preventDefault(); onFile(e.dataTransfer.files?.[0]); }}>
      <header className="chat-header">
        <span className="assistant-mark" aria-hidden="true">✓</span>
        <div className="min-w-0">
          <h1>Pay Crosscheck</h1>
          <p>Bản demo độc lập tại MoMo TechDay</p>
        </div>
      </header>

      <main className="chat-thread">
        {msgs.length === 0 && (
          <section className="welcome">
            <div className="welcome-icon" aria-hidden="true">
              <span className="assistant-mark">✓</span>
              <span className="welcome-spark">✦</span>
            </div>
            <h2>Tin này có đáng tin?</h2>
            <p>Gửi tin nhắn, đường link, ảnh chụp SMS hoặc mã QR. Mình sẽ đối chiếu người gửi tự xưng với địa chỉ đích.</p>
            <div className="examples">
              <h3>Thử một tin nhắn mẫu</h3>
              <div className="example-grid">
                {EXAMPLES.map((ex, i) => (
                  <button key={ex} onClick={() => send(ex, null)} className="example-button">
                    {EXAMPLE_LABELS[i]}<span aria-hidden="true">↗</span>
                  </button>
                ))}
              </div>
            </div>
          </section>
        )}
        {msgs.map((m, i) =>
          m.who === "me" ? (
            <div key={i} className="message-row message-row-user">
              <div className="user-message">
                {m.image && <img src={m.image} alt="ảnh đã gửi" />}
                {m.text && defangText(m.text)}
              </div>
            </div>
          ) : (
            <div key={i} className="message-row">
              <span className="assistant-mark assistant-mark-small" aria-hidden="true">✓</span>
              {m.verdict ? <VerdictCard v={m.verdict} /> : (
                <p className="assistant-message">{m.text}</p>
              )}
            </div>
          ),
        )}
        {busy && (
          <div className="message-row" role="status">
            <span className="assistant-mark assistant-mark-small" aria-hidden="true">✓</span>
            <p className="assistant-message">{STAGE_VI[stage] || "Đang kiểm tra…"}</p>
          </div>
        )}
        <div ref={endRef} />
      </main>

      <footer className="chat-footer">
        <div className="composer">
          {img && (
            <div className="attachment-preview">
              <img src={img.data} alt="" className="h-10 w-10 object-cover rounded" />
              <span className="truncate flex-1">{img.name}</span>
              <button onClick={() => setImg(null)} aria-label="Bỏ ảnh đính kèm" className="attachment-remove">×</button>
            </div>
          )}
          <div className="composer-row">
            <button onClick={() => fileRef.current?.click()} title="Đính kèm ảnh chụp hoặc mã QR"
              aria-label="Đính kèm ảnh chụp hoặc mã QR" className="attach-button">+</button>
            <input ref={fileRef} type="file" accept="image/*" className="hidden" onChange={(e) => onFile(e.target.files?.[0])} />
            <textarea value={text} onChange={(e) => setText(e.target.value)} onPaste={onPaste} rows={1}
              onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }}
              aria-label="Tin nhắn cần kiểm tra" placeholder="Dán tin, link hoặc ảnh…" />
            <button onClick={() => send()} disabled={busy || (!text.trim() && !img)}
              className="send-button">Gửi <span aria-hidden="true">↑</span></button>
          </div>
        </div>
      </footer>
    </div>
  );
}
