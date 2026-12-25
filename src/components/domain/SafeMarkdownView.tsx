import type { ReactNode } from "react";
import {
  parseSafeMarkdown,
  type SafeInlineToken,
  type SafeMarkdownBlock,
} from "@/server/security/safe-markdown";

function tokenFingerprint(tok: SafeInlineToken): string {
  switch (tok.type) {
    case "link":
      return `link:${tok.href}:${tok.label}`;
    default:
      return `${tok.type}:${tok.text}`;
  }
}

function renderInlineToken(
  tok: SafeInlineToken,
  key: string,
  imageBlockedLabel: string,
): ReactNode {
  switch (tok.type) {
    case "text": {
      const displayText =
        imageBlockedLabel !== "[Image blocked]" && tok.text.includes("[Image blocked]")
          ? tok.text.replaceAll("[Image blocked]", imageBlockedLabel)
          : tok.text;
      return <span key={key}>{displayText}</span>;
    }
    case "code":
      return (
        <code
          key={key}
          className="font-mono-data rounded-[4px] border border-[var(--line)] bg-[var(--paper-2)] px-1 py-0.5 text-xs"
        >
          {tok.text}
        </code>
      );
    case "strong":
      return (
        <strong key={key} className="font-semibold">
          {tok.text}
        </strong>
      );
    case "em":
      return <em key={key}>{tok.text}</em>;
    case "link":
      return (
        <a
          key={key}
          href={tok.href}
          target="_blank"
          rel="noopener noreferrer nofollow"
          className="underline text-[var(--accent-ink)] break-all"
        >
          {tok.label}
        </a>
      );
    default:
      return null;
  }
}

function InlineTokens({
  tokens,
  imageBlockedLabel,
}: {
  tokens: SafeInlineToken[];
  imageBlockedLabel: string;
}) {
  const seen = new Map<string, number>();
  return (
    <>
      {tokens.map((tok) => {
        const base = tokenFingerprint(tok);
        const count = (seen.get(base) ?? 0) + 1;
        seen.set(base, count);
        return renderInlineToken(tok, `${base}#${count}`, imageBlockedLabel);
      })}
    </>
  );
}

function blockFingerprint(block: SafeMarkdownBlock): string {
  switch (block.type) {
    case "code_block":
      return `code:${block.language}:${block.code.slice(0, 32)}`;
    case "list":
      return `list:${block.items.length}:${block.items[0]?.map(tokenFingerprint).join("|").slice(0, 32) ?? ""}`;
    default:
      return `${block.type}:${block.tokens.map(tokenFingerprint).join("|").slice(0, 32)}`;
  }
}

function renderBlock(block: SafeMarkdownBlock, key: string, imageBlockedLabel: string): ReactNode {
  switch (block.type) {
    case "heading":
      return (
        <h3 key={key} className="font-display text-base font-bold pt-2">
          <InlineTokens tokens={block.tokens} imageBlockedLabel={imageBlockedLabel} />
        </h3>
      );
    case "paragraph":
      return (
        <p key={key} className="[overflow-wrap:anywhere]">
          <InlineTokens tokens={block.tokens} imageBlockedLabel={imageBlockedLabel} />
        </p>
      );
    case "code_block":
      return (
        <pre
          key={key}
          className="font-mono-data overflow-x-auto rounded-[4px] border border-[var(--line-strong)] bg-[var(--paper-2)] p-3 text-xs"
        >
          <code>{block.code}</code>
        </pre>
      );
    case "list": {
      const seenItems = new Map<string, number>();
      return (
        <ul key={key} className="list-disc space-y-1 pl-5">
          {block.items.map((itemTokens) => {
            const base = itemTokens.map(tokenFingerprint).join("|").slice(0, 40);
            const count = (seenItems.get(base) ?? 0) + 1;
            seenItems.set(base, count);
            return (
              <li key={`${key}:li:${base}#${count}`}>
                <InlineTokens tokens={itemTokens} imageBlockedLabel={imageBlockedLabel} />
              </li>
            );
          })}
        </ul>
      );
    }
    case "blockquote":
      return (
        <blockquote
          key={key}
          className="border-l-2 border-[var(--accent)] pl-3 text-[var(--muted)]"
        >
          <InlineTokens tokens={block.tokens} imageBlockedLabel={imageBlockedLabel} />
        </blockquote>
      );
    default:
      return null;
  }
}

/**
 * Pure React Server Component rendering `parseSafeMarkdown()` AST directly to JSX.
 * Zero `dangerouslySetInnerHTML`, zero raw HTML, zero external images, zero client JS.
 */
export function SafeMarkdownView({
  markdown,
  emptyLabel,
  imageBlockedLabel = "[Image blocked]",
}: {
  markdown: string;
  emptyLabel: string;
  imageBlockedLabel?: string;
}) {
  const trimmed = markdown.trim();
  if (!trimmed) {
    return <p className="text-sm text-[var(--muted)]">{emptyLabel}</p>;
  }

  const blocks = parseSafeMarkdown(trimmed);
  if (blocks.length === 0) {
    return <p className="text-sm text-[var(--muted)]">{emptyLabel}</p>;
  }

  const seenBlocks = new Map<string, number>();
  return (
    <div className="space-y-3 text-sm leading-[1.65] text-[var(--ink)]">
      {blocks.map((block) => {
        const base = blockFingerprint(block);
        const count = (seenBlocks.get(base) ?? 0) + 1;
        seenBlocks.set(base, count);
        return renderBlock(block, `${base}#${count}`, imageBlockedLabel);
      })}
    </div>
  );
}
