import { useEffect, useRef, useState } from "react";
import brandMark from "./assets/pay-crosscheck-mark.png";
import wordmark from "./assets/pay-crosscheck-wordmark.png";
import mascot from "./assets/pay-crosscheck-mascot.png";

const API_KEY = import.meta.env.VITE_API_KEY || "";

const LEVEL = {
  danger: { label: "Nguy hiểm", icon: "!" },
  caution: { label: "Cần cẩn trọng", icon: "!" },
  likely_safe: { label: "Có vẻ an toàn", icon: "✓" },
  insufficient: { label: "Chưa đủ thông tin", icon: "?" },
};

const STAGE_VI = {
  ingest: "Đọc tin nhắn, đường link và ảnh…",
  url_intel: "Tra danh sách lừa đảo, tên miền chính thức và mở thử trang trong môi trường cô lập…",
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

function AssistantAvatar({ intro = false }) {
  return (
    <span className={intro ? "assistant-avatar assistant-avatar-intro" : "assistant-avatar"} aria-hidden="true">
      <img src={mascot} alt="" width={1254} height={1254} decoding="async" />
    </span>
  );
}

function VerdictCard({ v }) {
  const lv = LEVEL[v.risk_level];
  return (
    <div className="verdict-card" data-risk={v.risk_level}>
      <div className="verdict-banner">
        <span className="verdict-icon" aria-hidden="true">{lv.icon}</span>
        <strong>{lv.label}</strong>
        {v.risk_level !== "insufficient" && (
          <span className="verdict-score">Rủi ro {Math.round(v.score * 100)}/100</span>
        )}
      </div>
      <div className="verdict-body">
        {v.follow_up_question && <p className="font-medium">{v.follow_up_question}</p>}
        {v.evidence.length > 0 && (
          <div>
            <h2 className="card-label">Bằng chứng</h2>
            <ul className="list-disc pl-5 space-y-1 text-[15px]">
              {v.evidence.map((e, i) => <li key={i}>{e.text_vi}</li>)}
            </ul>
          </div>
        )}
        <div className="verification">
          <h2 className="card-label">Bạn nên làm gì</h2>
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
                  <div key={`${match.basis}-${match.checked_domain}`} className="campaign-match">
                    <p><code>{match.checked_domain}</code>{match.basis === "shared_landing"
                      ? <> là trang đích chung của các link đã xác minh trên {match.related_count} tên miền.</>
                      : match.basis === "page_content"
                        ? <> có cùng mẫu nội dung với trang trên {match.related_count} tên miền đã xác minh.</>
                        : <> có mẫu tên giống {match.related_count} tên miền đã được báo cáo.</>}
                    </p>
                    {match.basis === "page_content" && <p>Trùng tiêu đề, lời dụ và yêu cầu nhập dữ liệu nhạy cảm hoặc cài APK.</p>}
                    {match.basis === "shared_landing" && <p>Trùng địa chỉ trang đích và nội dung hiển thị sau khi chạy JavaScript.</p>}
                    <ul>
                      {match.related_domains.map((domain) => <li key={domain}><code>{domain}</code></li>)}
                    </ul>
                  </div>
                ))}
                <p className="campaign-note">Mối liên hệ giữa các tên miền vẫn cần xác minh.</p>
              </>
            ) : (
              <p className="campaign-match">Chưa tìm thấy cụm tương tự trong các nguồn đã tra.</p>
            )}
            {v.campaign_sources?.length > 0 && (
              <p className="campaign-note">Đã tra {v.campaign_sources.join(" và ")}.</p>
            )}
          </section>
        )}
        {v.defanged_urls?.length > 0 && (
          <div className="text-sm">
            <h2 className="card-label">Địa chỉ đã phát hiện</h2>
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
        <h1 className="brand-title">
          <span className="sr-only">Pay Crosscheck</span>
          <img className="brand-wordmark" src={wordmark} alt="" width={920} height={240} />
          <span className="brand-fallback" aria-hidden="true">
            <img src={brandMark} alt="" width={216} height={216} />
            <span><span>Pay</span> Crosscheck</span>
          </span>
        </h1>
        <p className="brand-caption">Demo độc lập · MoMo TechDay</p>
      </header>

      <main className="chat-thread" aria-label="Cuộc trò chuyện">
        <div className="message-row">
          <AssistantAvatar intro />
          <div className="welcome">
            <div className="assistant-message welcome-message">
              <p><strong>Chào bạn!</strong></p>
              <p>Bạn gửi tin nhắn, đường link hoặc ảnh chụp cần kiểm tra nhé.</p>
            </div>
            {msgs.length === 0 && (
              <section className="examples" aria-label="Tin nhắn mẫu">
                <h2>Thử một tin nhắn mẫu</h2>
                <div className="example-options">
                  {EXAMPLES.map((ex, i) => (
                    <button key={ex} onClick={() => send(ex, null)} className="example-button">{EXAMPLE_LABELS[i]}</button>
                  ))}
                </div>
              </section>
            )}
          </div>
        </div>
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
              <AssistantAvatar />
              {m.verdict ? <VerdictCard v={m.verdict} /> : (
                <p className="assistant-message">{m.text}</p>
              )}
            </div>
          ),
        )}
        {busy && (
          <div className="message-row" role="status">
            <AssistantAvatar />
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
              className="send-button">Gửi</button>
          </div>
        </div>
      </footer>
    </div>
  );
}
