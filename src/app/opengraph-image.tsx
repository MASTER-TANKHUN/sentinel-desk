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
        backgroundColor: "#0b0d11",
        color: "#f1f5f9",
        padding: "56px 64px",
        borderTop: "8px solid #58a6ff",
        fontFamily: "system-ui, -apple-system, sans-serif",
      }}
    >
      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderBottom: "1px solid #263040",
          paddingBottom: "22px",
        }}
      >
        <div style={{ display: "flex", alignItems: "center", gap: "14px" }}>
          <div
            style={{
              width: "16px",
              height: "16px",
              backgroundColor: "#f1f5f9",
            }}
          />
          <span style={{ fontSize: 28, fontWeight: 700, letterSpacing: "-0.02em" }}>
            SentinelDesk
          </span>
        </div>
        <span style={{ fontSize: 18, color: "#94a3b8" }}>OWASP ASVS 5.0 L2 + L3 CONTROLS</span>
      </div>

      <div style={{ display: "flex", flexDirection: "column", gap: "20px" }}>
        <div
          style={{
            fontSize: 54,
            fontWeight: 700,
            lineHeight: 1.12,
            letterSpacing: "-0.03em",
            color: "#f1f5f9",
          }}
        >
          Vulnerability, findings, and remediation triage on locked Firestore.
        </div>
        <div style={{ fontSize: 23, color: "#94a3b8", lineHeight: 1.45 }}>
          Zero-Client-DB Strict BFF · Argon2id + FIDO2 Passkeys · Cloud KMS Envelope Evidence ·
          16-Shard ECDSA Audit Chain
        </div>
      </div>

      <div
        style={{
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          borderTop: "1px solid #263040",
          paddingTop: "20px",
          fontSize: 18,
          color: "#94a3b8",
        }}
      >
        <span style={{ color: "#79c0ff" }}>firestore.rules: allow read, write: if false;</span>
        <span style={{ color: "#f1f5f9", fontWeight: 700 }}>By Master T · MASTER-TANKHUN</span>
      </div>
    </div>,
    { ...size },
  );
}
