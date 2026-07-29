import { defineConfig, globalIgnores } from "eslint/config";
import nextVitals from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const eslintConfig = defineConfig([
  ...nextVitals,
  ...nextTs,
  // Override default ignores of eslint-config-next.
  globalIgnores([
    // Default ignores of eslint-config-next:
    ".next/**",
    "out/**",
    "build/**",
    "next-env.d.ts",
    // Vendored pdf.js worker, copied from pdfjs-dist by the postinstall step.
    "public/pdfjs/**",
    // Vendored meSpeak (GPL-3.0) engine + voice data for the read-aloud
    // fallback. Third-party and unmodified: linting it added 2 errors and 969
    // warnings to a CI gate over code we do not own.
    "public/mespeak/**",
  ]),
]);

export default eslintConfig;
