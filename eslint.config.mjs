import babelParser from "@babel/eslint-parser";
import nextPlugin from "@next/eslint-plugin-next";
import securityPlugin from "eslint-plugin-security";

const sharedPlugins = {
  security: securityPlugin,
  "@next/next": nextPlugin,
};

const sharedRules = {
  ...securityPlugin.configs.recommended.rules,
  ...nextPlugin.configs.recommended.rules,
  ...nextPlugin.configs["core-web-vitals"].rules,
  // Reduce noisy false positives on static-key typed object lookups while keeping real sinks active
  "security/detect-object-injection": "off",
};

export default [
  {
    ignores: [
      ".next/**",
      "node_modules/**",
      "coverage/**",
      ".stryker-tmp/**",
      "reports/**",
      "playwright-report/**",
      "test-results/**",
      "Review/**",
    ],
  },
  {
    files: ["**/*.{ts,tsx}"],
    languageOptions: {
      parser: babelParser,
      parserOptions: {
        requireConfigFile: false,
        babelOptions: {
          presets: ["@babel/preset-typescript", ["@babel/preset-react", { runtime: "automatic" }]],
        },
      },
    },
    plugins: sharedPlugins,
    rules: sharedRules,
  },
  {
    files: ["**/*.{js,mjs,cjs}"],
    plugins: sharedPlugins,
    rules: sharedRules,
  },
  {
    // Build/dev scripts and tests intentionally read dynamic workspace paths via fs
    files: ["scripts/**/*.ts", "tests/**/*.ts"],
    rules: {
      "security/detect-non-literal-fs-filename": "off",
    },
  },
];
