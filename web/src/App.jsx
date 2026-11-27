import { useEffect, useRef, useState } from "react";

const API_KEY = import.meta.env.VITE_API_KEY || "";

const LEVEL = {
  danger: { label: "Nguy hiểm", icon: "⛔", cls: "bg-red-600 text-white" },
  caution: { label: "Cần cẩn trọng", icon: "⚠️", cls: "bg-amber-500 text-black" },
  likely_safe: { label: "Có vẻ an toàn", icon: "✅", cls: "bg-emerald-600 text-white" },
  insufficient: { label: "Chưa đủ thông tin", icon: "❔", cls: "bg-slate-500 text-white" },
};

const STAGE_VI = {
  ingest: "Đọc tin nhắn, link và mã QR…",
  url_intel: "Tra danh sách lừa đảo và tên miền chính thức…",
  claims: "Xác định người gửi tự xưng và yêu cầu…",
  findings: "Đối chiếu người gửi với địa chỉ thật…",
};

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
    <div className="rounded-2xl border border-[var(--line)] bg-[var(--panel)] p-4 shadow-sm space-y-3 max-w-[560px]">
      <div className="flex items-center gap-2 flex-wrap">
        <span className={`rounded-full px-3 py-1 text-sm font-semibold ${lv.cls}`}>
          {lv.icon} {lv.label}
        </span>
        <span className="text-xs text-[var(--ink2)]">điểm rủi ro {Math.round(v.score * 100)}/100</span>
      </div>
      {v.follow_up_question && <p className="font-medium">{v.follow_up_question}</p>}
      {v.evidence.length > 0 && (
        <div>
          <p className="text-xs font-semibold uppercase tracking-wide text-[var(--ink2)] mb-1">Bằng chứng</p>
          <ul className="list-disc pl-5 space-y-1 text-[15px]">
            {v.evidence.map((e, i) => (
              <li key={i}>{e.text_vi}</li>
            ))}
          </ul>
        </div>
      )}
      <div className="rounded-xl border p-3" style={{ background: "color-mix(in srgb, var(--brand) 12%, transparent)", borderColor: "color-mix(in srgb, var(--brand) 40%, transparent)" }}>
        <p className="text-xs font-semibold uppercase tracking-wide text-[var(--brand)] mb-1">Bạn nên làm gì</p>
        <p className="text-[15px]">{v.verification_step}</p>
      </div>
      {v.defanged_urls?.length > 0 && (
        <div className="text-sm">
          <p className="text-xs font-semibold uppercase tracking-wide text-[var(--ink2)] mb-1">Địa chỉ đã phát hiện (đã vô hiệu hoá, không bấm được)</p>
          {v.defanged_urls.map((u) => (
            <code key={u} className="block break-all text-[var(--ink2)]">{u}</code>
          ))}
        </div>
      )}
      {v.unverified?.length > 0 && (
        <details className="text-sm text-[var(--ink2)]">
          <summary className="cursor-pointer">Chưa xác minh được ({v.unverified.length})</summary>
          <ul className="list-disc pl-5 mt-1">
            {v.unverified.map((u, i) => (
              <li key={i}>{u}</li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

export default function App() {
  const [msgs, setMsgs] = useState([
    { who: "bot", text: "Xin chào! Gửi cho mình tin nhắn, đường link hoặc ảnh chụp mã QR mà bạn thấy đáng ngờ. Mình sẽ đối chiếu người gửi tự xưng với địa chỉ thật và chỉ cho bạn một bước để tự kiểm tra." },
  ]);
  const [text, setText] = useState("");
  const [img, setImg] = useState(null);
  const [busy, setBusy] = useState(false);
  const [stage, setStage] = useState("");
  const endRef = useRef(null);
  const fileRef = useRef(null);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: "smooth" });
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

  return (
    <div className="h-full flex flex-col max-w-3xl mx-auto"
      onDragOver={(e) => e.preventDefault()}
      onDrop={(e) => { e.preventDefault(); onFile(e.dataTransfer.files?.[0]); }}>
      <header className="px-4 py-3 border-b border-[var(--line)] bg-[var(--panel)] flex items-center gap-3">
        <div className="h-9 w-9 rounded-full bg-[var(--brand)] text-white grid place-items-center font-bold">✓</div>
        <div className="min-w-0">
          <h1 className="font-semibold leading-tight">Pay Crosscheck</h1>
          <p className="text-xs text-[var(--ink2)]">Bản demo kiểm tra lừa đảo · không phải ứng dụng chính thức của MoMo</p>
        </div>
      </header>

      <main className="flex-1 overflow-y-auto px-4 py-4 space-y-3">
        {msgs.map((m, i) =>
          m.who === "me" ? (
            <div key={i} className="flex justify-end">
              <div className="max-w-[85%] rounded-2xl rounded-br-sm bg-[var(--me)] text-[var(--me-ink)] px-3 py-2 whitespace-pre-wrap break-words">
                {m.image && <img src={m.image} alt="ảnh đã gửi" className="max-h-48 rounded-lg mb-1" />}
                {m.text && defangText(m.text)}
              </div>
            </div>
          ) : (
            <div key={i} className="flex">
              {m.verdict ? <VerdictCard v={m.verdict} /> : (
                <div className="max-w-[85%] rounded-2xl rounded-bl-sm bg-[var(--panel)] border border-[var(--line)] px-3 py-2">{m.text}</div>
              )}
            </div>
          ),
        )}
        {busy && <div className="text-sm text-[var(--ink2)] animate-pulse">{STAGE_VI[stage] || "Đang kiểm tra…"}</div>}
        {msgs.length === 1 && (
          <div className="pt-2">
            <p className="text-xs text-[var(--ink2)] mb-2">Thử nhanh với ví dụ:</p>
            <div className="flex flex-col gap-2">
              {EXAMPLES.map((ex) => (
                <button key={ex} onClick={() => send(ex, null)}
                  className="text-left text-sm rounded-xl border border-[var(--line)] bg-[var(--panel)] px-3 py-2 hover:border-[var(--brand)] min-h-11">
                  {defangText(ex)}
                </button>
              ))}
            </div>
          </div>
        )}
        <div ref={endRef} />
      </main>

      <footer className="border-t border-[var(--line)] bg-[var(--panel)] p-3">
        {img && (
          <div className="mb-2 flex items-center gap-2 text-sm">
            <img src={img.data} alt="" className="h-10 w-10 object-cover rounded" />
            <span className="truncate flex-1">{img.name}</span>
            <button onClick={() => setImg(null)} className="text-[var(--ink2)] px-2">Bỏ</button>
          </div>
        )}
        <div className="flex gap-2 items-end">
          <button onClick={() => fileRef.current?.click()} title="Gửi ảnh / mã QR"
            className="h-11 w-11 shrink-0 rounded-full border border-[var(--line)] grid place-items-center text-lg">📎</button>
          <input ref={fileRef} type="file" accept="image/*" className="hidden" onChange={(e) => onFile(e.target.files?.[0])} />
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={1}
            onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); send(); } }}
            placeholder="Dán tin nhắn / link nghi ngờ…"
            className="flex-1 resize-none rounded-2xl border border-[var(--line)] bg-transparent px-3 py-2.5 outline-none focus:border-[var(--brand)] max-h-40" />
          <button onClick={() => send()} disabled={busy}
            className="h-11 shrink-0 rounded-full bg-[var(--brand)] text-white px-4 font-medium disabled:opacity-50">Gửi</button>
        </div>
      </footer>
    </div>
  );
}
