"use client";

import { Turnstile, type TurnstileInstance } from "@marsidev/react-turnstile";
import { type RefObject, useEffect, useState } from "react";

type TurnstileTheme = "light" | "dark" | "auto";

function readDocumentTheme(): TurnstileTheme {
  if (typeof document === "undefined") {
    return "auto";
  }
  const attr = document.documentElement.getAttribute("data-theme");
  return attr === "light" || attr === "dark" ? attr : "auto";
}

export function TurnstileField({
  siteKey,
  action,
  locale,
  turnstileRef,
  onToken,
}: {
  siteKey?: string;
  action: "login" | "signup" | "forgot_password";
  locale: "en" | "th";
  turnstileRef?: RefObject<TurnstileInstance | undefined>;
  onToken: (token: string | undefined) => void;
}) {
  const [theme, setTheme] = useState<TurnstileTheme>("auto");

  useEffect(() => {
    const sync = () => setTheme(readDocumentTheme());
    sync();
    const observer = new MutationObserver(sync);
    observer.observe(document.documentElement, {
      attributes: true,
      attributeFilter: ["data-theme"],
    });
    return () => observer.disconnect();
  }, []);

  const trimmedKey = siteKey?.trim();
  if (!trimmedKey) {
    return null;
  }

  return (
    <div className="flex justify-center">
      <Turnstile
        key={theme}
        ref={turnstileRef}
        siteKey={trimmedKey}
        options={{
          action,
          language: locale,
          theme,
        }}
        onSuccess={(token) => onToken(token)}
        onExpire={() => onToken(undefined)}
        onError={() => onToken(undefined)}
      />
    </div>
  );
}
