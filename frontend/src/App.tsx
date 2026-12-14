import React, { useEffect, useRef, useState } from "react";

type Mode = "SHADOW_COPILOT" | "TACTICAL_DELEGATION";

interface TacticalCard {
  id: string;
  severity: "INFO" | "WARNING" | "CRITICAL";
  title: string;
  body: string;
}

export const App: React.FC = () => {
  const [mode, setMode] = useState<Mode>("SHADOW_COPILOT");
  const [role, setRole] = useState<"tier1_operator" | "supervisor">("tier1_operator");
  const [fpeId, setFpeId] = useState<string>("Pendiente");
  const [jwtPreview, setJwtPreview] = useState<string>("");
  const [cards, setCards] = useState<TacticalCard[]>([]);
  const [utterance, setUtterance] = useState<string>("");
  const [legalBanner, setLegalBanner] = useState<string>("");
  const [micActive, setMicActive] = useState<boolean>(false);

  const wsRef = useRef<WebSocket | null>(null);
  const debounceTimer = useRef<number | null>(null);
  const playbackCtxRef = useRef<AudioContext | null>(null);

  useEffect(() => {
    const sid = crypto.randomUUID();
    const ws = new WebSocket(
      `ws://localhost:8080/ws/operator/${sid}?customer_dni=12345678Z&role=${role}`
    );
    wsRef.current = ws;

    ws.onmessage = async (evt) => {
      const msg = JSON.parse(evt.data);
      if (msg.type === "session_initialized") {
        setFpeId(msg.fpe_customer_id);
        setJwtPreview(msg.jwt_preview);
      } else if (msg.type === "mode_changed") {
        setMode(msg.mode);
      } else if (msg.type === "legal_disclosure_required") {
        setLegalBanner(msg.text);
      } else if (msg.type === "tactical_card") {
        setCards((prev) => [{ id: crypto.randomUUID(), ...msg }, ...prev]);
      } else if (msg.type === "guardrail_blocked") {
        setCards((prev) => [
          {
            id: crypto.randomUUID(),
            severity: "CRITICAL",
            title: `Bloqueo Model Armor: ${msg.reason}`,
            body: `Entrada redactada: ${msg.redacted_input}`,
          },
          ...prev,
        ]);
      } else if (msg.type === "audio_flush") {
        if (playbackCtxRef.current) {
          await playbackCtxRef.current.close();
          playbackCtxRef.current = null;
        }
        setLegalBanner("Turno vocal recuperado por el operador humano (<150 ms).");
      } else if (msg.type === "audio_out") {
        playPcm24k(msg.pcm24k_b64);
      }
    };

    return () => {
      ws.close();
      playbackCtxRef.current?.close();
    };
  }, [role]);

  const playPcm24k = (b64: string) => {
    const ctx = playbackCtxRef.current ?? new AudioContext({ sampleRate: 24000 });
    playbackCtxRef.current = ctx;
    const bin = atob(b64);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    const pcm16 = new Int16Array(bytes.buffer);
    const buffer = ctx.createBuffer(1, pcm16.length, 24000);
    const channel = buffer.getChannelData(0);
    for (let i = 0; i < pcm16.length; i++) channel[i] = pcm16[i] / 32768;
    const src = ctx.createBufferSource();
    src.buffer = buffer;
    src.connect(ctx.destination);
    src.start();
  };

  const startMic16k = async () => {
    const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
    const ctx = new AudioContext({ sampleRate: 16000 });
    const source = ctx.createMediaStreamSource(stream);
    const processor = ctx.createScriptProcessor(512, 1, 1);
    processor.onaudioprocess = (e) => {
      const float32 = e.inputBuffer.getChannelData(0);
      const pcm16 = new Int16Array(float32.length);
      for (let i = 0; i < float32.length; i++) {
        pcm16[i] = Math.max(-1, Math.min(1, float32[i])) * 32767;
      }
      const bytes = new Uint8Array(pcm16.buffer);
      let bin = "";
      bytes.forEach((b) => (bin += String.fromCharCode(b)));
      wsRef.current?.send(JSON.stringify({ type: "audio_chunk", pcm_b64: btoa(bin) }));
    };
    source.connect(processor);
    processor.connect(ctx.destination);
    setMicActive(true);
  };

  const sendUtterance = () => {
    if (!utterance.trim()) return;
    if (debounceTimer.current) window.clearTimeout(debounceTimer.current);
    debounceTimer.current = window.setTimeout(() => {
      wsRef.current?.send(JSON.stringify({ type: "transcript_turn", speaker: "customer", text: utterance }));
      setUtterance("");
    }, 300);
  };

  return (
    <main style={{ fontFamily: "system-ui", padding: "1.5rem", maxWidth: 1100, margin: "0 auto" }}>
      <header style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
        <div>
          <h1>IberiaFibra Copiloto Táctico</h1>
          <small>
            Transcripción IA activa (Aviso AEPD) · FPE Cliente: <code>{fpeId}</code> · JWT:{" "}
            <code>{jwtPreview}</code>
          </small>
        </div>
        <select value={role} onChange={(e) => setRole(e.target.value as typeof role)}>
          <option value="tier1_operator">Operador Tier-1 (Máx. 15 EUR)</option>
          <option value="supervisor">Supervisor (Aprobación HITL)</option>
        </select>
      </header>

      {legalBanner && (
        <div style={{ background: "#fff4e5", padding: "0.75rem", margin: "1rem 0", borderLeft: "4px solid #f59e0b" }}>
          {legalBanner}
        </div>
      )}

      <section style={{ display: "flex", gap: "0.75rem", margin: "1rem 0" }}>
        <button
          onClick={() => wsRef.current?.send(JSON.stringify({ type: "set_mode", mode: "SHADOW_COPILOT" }))}
          disabled={mode === "SHADOW_COPILOT"}
        >
          Co-piloto Silencioso
        </button>
        <button
          onClick={() => wsRef.current?.send(JSON.stringify({ type: "set_mode", mode: "TACTICAL_DELEGATION" }))}
          disabled={mode === "TACTICAL_DELEGATION"}
        >
          Delegar Voz (Art. 50)
        </button>
        <button
          onClick={() => wsRef.current?.send(JSON.stringify({ type: "operator_barge_in" }))}
          style={{ background: "#dc2626", color: "#fff" }}
        >
          Recuperar Voz (Barge-In)
        </button>
        <button onClick={startMic16k} disabled={micActive}>
          {micActive ? "Micrófono 16 kHz activo" : "Activar Micrófono"}
        </button>
      </section>

      <section style={{ display: "flex", gap: "0.5rem", marginBottom: "1rem" }}>
        <input
          value={utterance}
          onChange={(e) => setUtterance(e.target.value)}
          placeholder="Turno del cliente (ej. 'Se me corta la fibra', 'Abono 25 EUR', o tarjeta)..."
          style={{ flex: 1, padding: "0.5rem" }}
        />
        <button onClick={sendUtterance}>Enviar turno</button>
      </section>

      <section>
        <h2>Tarjetas Tácticas e Inspector de Seguridad</h2>
        {cards.map((c) => (
          <article key={c.id} style={{ border: "1px solid #cbd5e1", padding: "0.75rem", marginBottom: "0.5rem" }}>
            <strong>[{c.severity}] {c.title}</strong>
            <p style={{ margin: "0.25rem 0 0" }}>{c.body}</p>
          </article>
        ))}
      </section>
    </main>
  );
};
