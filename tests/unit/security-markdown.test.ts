import fc from "fast-check";
import { describe, expect, it } from "vitest";
import {
  escapeHtml,
  parseSafeMarkdown,
  renderSafeMarkdownToHtml,
  sanitizeMarkdownUrl,
} from "@/server/security/safe-markdown";

describe("safe-markdown security module (ASVS 5.0 V1.2 / V1.5 + anti-tracking-pixel)", () => {
  it("escapes all critical HTML characters", () => {
    expect(escapeHtml(`<script>alert("x" & 'y')</script>`)).toBe(
      "&lt;script&gt;alert(&quot;x&quot; &amp; &#39;y&#39;)&lt;/script&gt;",
    );
  });

  it("allows only https/http URLs and rejects dangerous protocols, spaces, empty, or oversized URLs", () => {
    expect(sanitizeMarkdownUrl("https://owasp.org/ASVS")).toBe("https://owasp.org/ASVS");
    expect(sanitizeMarkdownUrl("http://localhost:3000/poc")).toBe("http://localhost:3000/poc");
    expect(sanitizeMarkdownUrl("")).toBeNull();
    expect(sanitizeMarkdownUrl("   ")).toBeNull();
    expect(sanitizeMarkdownUrl(`https://owasp.org/${"a".repeat(2050)}`)).toBeNull();
    expect(sanitizeMarkdownUrl("https://owasp.org/a b")).toBeNull();
    expect(sanitizeMarkdownUrl("javascript:alert(1)")).toBeNull();
    expect(sanitizeMarkdownUrl("java\tscript:alert(1)")).toBeNull();
    expect(sanitizeMarkdownUrl("java\x7fscript:alert(1)")).toBeNull();
    expect(sanitizeMarkdownUrl("data:text/html,<script>alert(1)</script>")).toBeNull();
    expect(sanitizeMarkdownUrl("vbscript:msgbox(1)")).toBeNull();
    expect(sanitizeMarkdownUrl("file:///etc/passwd")).toBeNull();
    expect(sanitizeMarkdownUrl("not a url")).toBeNull();
  });

  it("renders headings, lists, blockquotes, fenced code blocks, bold, em, inline code, and enforces maxLength", () => {
    const md = [
      "## Section Two",
      "",
      "> Quote line 1",
      "> Quote **bold** _italic_ `inline`",
      "",
      "- Item *one*",
      "* Item [empty](https://example.com/a)",
      "- [](https://example.com/bare)",
      "",
      "```bad lang!",
      "unsafe lang tag",
      "```",
      "",
      "Para line 1",
      "Para line 2 with unmatched [bracket and `tick and **stars",
    ].join("\r\n");

    const html = renderSafeMarkdownToHtml(md);
    expect(html).toContain("<h2>Section Two</h2>");
    expect(html).toContain(
      "<blockquote>Quote line 1 Quote <strong>bold</strong> <em>italic</em> <code>inline</code></blockquote>",
    );
    expect(html).toContain(
      `<ul><li>Item <em>one</em></li><li>Item <a href="https://example.com/a" rel="noopener noreferrer nofollow">empty</a></li><li><a href="https://example.com/bare" rel="noopener noreferrer nofollow">https://example.com/bare</a></li></ul>`,
    );
    expect(html).toContain(`<pre><code data-lang="">unsafe lang tag</code></pre>`);
    expect(html).toContain(
      "<p>Para line 1 Para line 2 with unmatched [bracket and `tick and **stars</p>",
    );

    // Enforce maxLength truncation
    const truncated = renderSafeMarkdownToHtml("HelloWorld12345", 5);
    expect(truncated).toBe("<p>Hello</p>");
  });

  it("blocks external markdown images to prevent IP tracking pixels and neutralizes raw HTML", () => {
    const md = [
      "# Finding PoC",
      "",
      "Click [OWASP](https://owasp.org) or [XSS](javascript:alert(1)).",
      "",
      "![tracker](https://attacker.example/pixel(1).png)",
      "",
      `<img src=x onerror="alert(1)"><script>alert(2)</script>`,
      "",
      "```http",
      "GET /api/v1/assets HTTP/1.1",
      "```",
    ].join("\n");

    const blocks = parseSafeMarkdown(md);
    expect(blocks.some((b) => b.type === "heading")).toBe(true);
    expect(blocks.some((b) => b.type === "code_block")).toBe(true);

    const html = renderSafeMarkdownToHtml(md);
    expect(html).toContain(
      `<a href="https://owasp.org" rel="noopener noreferrer nofollow">OWASP</a> or XSS.`,
    );
    expect(html).toContain("<p>[Image blocked]</p>");
    expect(html).toContain("&lt;img src=x onerror=&quot;alert(1)&quot;&gt;");
    expect(html).toContain(`<pre><code data-lang="http">GET /api/v1/assets HTTP/1.1</code></pre>`);
    expect(html).not.toContain("<img");
    expect(html).not.toContain("attacker.example");
    expect(html).not.toContain("<script");
    expect(html).not.toContain("javascript:");
  });

  it("PBT: arbitrary markdown with injected XSS vectors only emits strictly allowlisted safe HTML tags", () => {
    const ALLOWED_TAG_RE =
      /^<\/?(?:h[1-6]|p|pre|code|blockquote|ul|li|strong|em|a)>$|^<code data-lang="[a-z0-9_-]{0,24}">$|^<a href="https?:\/\/[^"<>]+" rel="noopener noreferrer nofollow">$/;

    const xssFragment = fc.constantFrom(
      "<script>alert(1)</script>",
      "<img src=x onerror=alert(1)>",
      "<svg onload=alert(1)>",
      "![px](https://evil.test/t.gif)",
      "[x](javascript:alert(1))",
      "[wiki](https://en.wikipedia.org/wiki/XSS_(computing))",
      "[y](data:text/html;base64,PHNjcmlwdD4=)",
      "```js\nalert(1)\n```",
      "**bold** _italic_ `code`",
    );

    fc.assert(
      fc.property(
        fc.array(fc.oneof(xssFragment, fc.string({ maxLength: 40 })), { maxLength: 10 }),
        (parts) => {
          const html = renderSafeMarkdownToHtml(parts.join("\n"));
          const rawTags = html.match(/<[^>]*>/g) ?? [];
          for (const tag of rawTags) {
            expect(tag, `Disallowed HTML tag emitted: ${tag}`).toMatch(ALLOWED_TAG_RE);
          }
          expect(html).not.toMatch(/<\s*(script|img|svg|iframe|object|embed|style|link)\b/i);
          expect(html).not.toMatch(/href\s*=\s*"\s*(javascript|vbscript|data):/i);
        },
      ),
      { numRuns: 150 },
    );
  });
});
