"use client";

import { Turnstile, type TurnstileInstance } from "@marsidev/react-turnstile";
import type { RefObject } from "react";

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
  const trimmedKey = siteKey?.trim();
  if (!trimmedKey) {
    return null;
  }

  return (
    <div className="flex justify-center">
      <Turnstile
        ref={turnstileRef}
        siteKey={trimmedKey}
        options={{
          action,
          language: locale,
          theme: "auto",
        }}
        onSuccess={(token) => onToken(token)}
        onExpire={() => onToken(undefined)}
        onError={() => onToken(undefined)}
      />
    </div>
  );
}
