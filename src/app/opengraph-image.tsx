import { ImageResponse } from "next/og";

export const alt = "SentinelDesk — Zero-Client-DB Vulnerability & Remediation Triage";
export const size = { width: 1200, height: 630 };
export const contentType = "image/png";

export default function OpenGraphImage() {
  return new ImageResponse(
    <div
      style={{
        width: "100%",
        height: "100%",
        display: "flex",
        flexDirection: "column",
        justifyContent: "space-between",
        backgroundColor: "#f3f1ea",
        color: "#121311",
        padding: "56px 64px",
        border: "12px solid #121311",
        fontFamily: "system-ui, -apple-system, sans-serif",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "2px solid #121311",
          paddingBottom: "20px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div
            style={{
              width: "22px",
              height: "22px",
              backgroundColor: "#c93b1f",
            }}
          />
          <span style={{ fontSize: 28, fontWeight: 700, letterSpacing: "-0.02em" }}>
            SentinelDesk
          </span>
        </div>
        <span style={{ fontSize: 18, color: "#5a5952", fontFamily: "monospace" }}>
          OWASP ASVS 5.0 L2 + L3 CONTROLS
        </span>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "18px" }}>
        <div
          style={{
            fontSize: 56,
            fontWeight: 800,
            lineHeight: 1.1,
            letterSpacing: "-0.03em",
            color: "#121311",
          }}
        >
          Vulnerability, findings, and remediation triage on locked Firestore.
        </div>
        <div style={{ fontSize: 24, color: "#5a5952", lineHeight: 1.4 }}>
          Zero-Client-DB Strict BFF · Argon2id + FIDO2 Passkeys · KMS Envelope Evidence · 16-Shard
          ECDSA Audit Chain
        </div>
      </div>

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderTop: "1px solid #5a5952",
          paddingTop: "18px",
          fontSize: 18,
          color: "#5a5952",
          fontFamily: "monospace",
        }}
      >
        <span>firestore.rules: allow read, write: if false;</span>
        <span style={{ color: "#962610", fontWeight: 700 }}>By Master T · MASTER-TANKHUN</span>
      </div>
    </div>,
    { ...size },
  );
}
