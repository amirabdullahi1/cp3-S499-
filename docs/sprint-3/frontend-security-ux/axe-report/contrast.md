# Computed Contrast — translucent color-mix() surfaces (Item 3.6 supplement)

**Generated:** 2026-07-29T02:39:12.941Z · **Regenerate:** `npm run dev` then `node scripts/contrast-report.mjs`

axe-core reports these surfaces as *incomplete: color-contrast* because it will
not auto-compute contrast through `color-mix()`/translucent backgrounds. This
script resolves each such surface to real sRGB pixels (browser colour engine),
composites the stack down to the opaque page background, and computes the WCAG
ratio — turning the triage's hand-measured values into reproducible numbers.

## Result: 0 failures; lowest ratio 4.8:1 (threshold 4.5:1 normal / 3:1 large)

| Theme | Surface | Sample text | Font px | Ratio | Threshold | Result |
| --- |---|---|---|---|---|---|
| light | `p.rounded-[4px]` | 6 endpoints disagree wit | 12 | **4.8:1** | 4.5:1 | Pass |
| light | `span.mono` | /docs | 12 | **4.8:1** | 4.5:1 | Pass |
| light | `span.font-mono` | API Online | 10 | **4.97:1** | 4.5:1 | Pass |
| light | `a.mono` | INC-brute_force_authenti | 14 | **5.21:1** | 4.5:1 | Pass |
| light | `a.mono` | INC-data_exfiltration-00 | 14 | **5.21:1** | 4.5:1 | Pass |
| light | `a.mono` | INC-lateral_movement-000 | 14 | **5.21:1** | 4.5:1 | Pass |
| light | `a.mono` | INC-privilege_escalation | 14 | **5.21:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | Revoke Access | 12 | **5.21:1** | 4.5:1 | Pass |
| light | `button.mono` | ▶ATK-0031 | 12 | **5.21:1** | 4.5:1 | Pass |
| light | `button.mono` | ▶ATK-0046 | 12 | **5.21:1** | 4.5:1 | Pass |
| light | `a.text-xs` | Swagger ↗ | 12 | **5.21:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | POST | 11 | **5.21:1** | 4.5:1 | Pass |
| light | `span.mono` | 2 | 11 | **5.31:1** | 4.5:1 | Pass |
| light | `span.ml-1` | (7) | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 00 | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 06 | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 12 | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 18 | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.ml-1` | (1) | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | none | 10 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 8 matches | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.text-faint` | ↕ | 11 | **5.31:1** | 4.5:1 | Pass |
| light | `p.mono` | detected 13 Jul, 18:22:1 | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.inline-block` | ▶ | 8 | **5.31:1** | 4.5:1 | Pass |
| light | `p.mono` | https://example.gov/pb#p | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `p.mt-1.5` | Set to an Ollama or comp | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `button.flex` | Dark | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `p.mt-1.5` | Applies immediately and  | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `p.mt-1.5` | Off by default: audio th | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | ACIRO API v0.1.0 · check | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 56ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.w-full` | Responded as documented. | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 57ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.w-full` | Accepted an empty body a | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 58ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 10ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 60ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 70ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 62ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 124ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 123ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `span.mono` | 200 · 65ms | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `p.mono` | 7 ok · 6 drift · 0 faili | 12 | **5.31:1** | 4.5:1 | Pass |
| light | `p.font-mono` | high | 10 | **5.51:1** | 4.5:1 | Pass |
| light | `span.mono` | 1 | 11 | **5.51:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | Drift | 11 | **5.51:1** | 4.5:1 | Pass |
| light | `p.font-mono` | critical | 10 | **5.74:1** | 4.5:1 | Pass |
| light | `span.mono` | 1 | 11 | **5.74:1** | 4.5:1 | Pass |
| dark | `p.font-mono` | critical | 10 | **5.77:1** | 4.5:1 | Pass |
| dark | `span.mono` | 1 | 11 | **5.77:1** | 4.5:1 | Pass |
| light | `p.font-mono` | low | 10 | **5.93:1** | 4.5:1 | Pass |
| light | `span.mono` | 1 | 11 | **5.93:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | Bias Check Passed | 12 | **5.93:1** | 4.5:1 | Pass |
| light | `span.mono` | department | 14 | **5.93:1** | 4.5:1 | Pass |
| light | `span.mono` | seniority | 14 | **5.93:1** | 4.5:1 | Pass |
| light | `span.mono` | job_title | 14 | **5.93:1** | 4.5:1 | Pass |
| light | `span.mono` | location | 14 | **5.93:1** | 4.5:1 | Pass |
| light | `span.mono` | nationality | 14 | **5.93:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | GET | 11 | **5.93:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | OK | 11 | **5.93:1** | 4.5:1 | Pass |
| light | `p.context-callout` | Contextual fields are ex | 12 | **5.98:1** | 4.5:1 | Pass |
| dark | `span.mono` | 2 | 11 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.ml-1` | (7) | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 00 | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 06 | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 12 | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 18 | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.ml-1` | (1) | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | none | 10 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 8 matches | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.text-faint` | ↕ | 11 | **6.24:1** | 4.5:1 | Pass |
| dark | `p.mono` | detected 13 Jul, 18:22:1 | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.inline-block` | ▶ | 8 | **6.24:1** | 4.5:1 | Pass |
| dark | `p.mono` | https://example.gov/pb#p | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `p.mt-1.5` | Set to an Ollama or comp | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `button.flex` | Light | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `p.mt-1.5` | Applies immediately and  | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `p.mt-1.5` | Off by default: audio th | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | ACIRO API v0.1.0 · check | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 53ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.w-full` | Responded as documented. | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.w-full` | Accepted an empty body a | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 10ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 15ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 57ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 61ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 118ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `span.mono` | 200 · 59ms | 12 | **6.24:1** | 4.5:1 | Pass |
| dark | `p.mono` | 7 ok · 6 drift · 0 faili | 12 | **6.24:1** | 4.5:1 | Pass |
| light | `p.font-mono` | medium | 10 | **6.25:1** | 4.5:1 | Pass |
| light | `span.mono` | 1 | 11 | **6.25:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | PUT | 11 | **6.25:1** | 4.5:1 | Pass |
| light | `a.relative` | Reasoning | 14 | **6.32:1** | 4.5:1 | Pass |
| light | `a.relative` | Chat Query | 14 | **6.32:1** | 4.5:1 | Pass |
| light | `a.relative` | Admin | 14 | **6.32:1** | 4.5:1 | Pass |
| light | `a.relative` | Threat Map | 14 | **6.32:1** | 4.5:1 | Pass |
| light | `a.mono` | ‹ All incidents | 12 | **6.36:1** | 4.5:1 | Pass |
| dark | `p.rounded-[4px]` | 6 endpoints disagree wit | 12 | **7.36:1** | 4.5:1 | Pass |
| dark | `span.mono` | /docs | 12 | **7.36:1** | 4.5:1 | Pass |
| light | `p.mono` | 8 incidents detected in  | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `span.flex-1` | Brute Force | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `span.flex-1` | Data Exfiltration | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `span.flex-1` | Lateral Movement | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `span.flex-1` | Privilege Escalation | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `button.mono` | Mon 13(7) | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `button.mono` | Tue 14(1) | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `label.field-label` | Type | 11 | **7.55:1** | 4.5:1 | Pass |
| light | `label.field-label` | Severity | 11 | **7.55:1** | 4.5:1 | Pass |
| light | `span.field-label` | Date | 11 | **7.55:1** | 4.5:1 | Pass |
| light | `label.field-label` | Rows | 11 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 17:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.0 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u0_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 18:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.1 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u1_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 19:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.2 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u2_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 20:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.3 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u3_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 21:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.4 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u4_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 22:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.5 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u5_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 23:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.6 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u6_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 14 Jul, 00:15:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 10.0.0.7 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | u7_eng | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `span.mono` | Showing 1–8 of 8 · one p | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | action | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 18:20:00 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `td.mono` | 13 Jul, 18:22:15 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `span.` | § Credential Access — Br | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `span.` | page 12 | 12 | **7.55:1** | 4.5:1 | Pass |
| light | `p.mt-2` | Generate fresh attack co | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Generates 10,000 fresh e | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Regenerate the synthetic | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Replace the active log c | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Raise the threshold to s | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Upload a PDF playbook. I | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.field-label` | Appearance | 11 | **7.55:1** | 4.5:1 | Pass |
| light | `p.field-label` | Read aloud | 11 | **7.55:1** | 4.5:1 | Pass |
| light | `p.border-b` | Attributes the detection | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `span.text-sm` | d | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `span.text-sm` | s | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `span.text-sm` | j | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `span.text-sm` | l | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `span.text-sm` | n | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Every endpoint from the  | 14 | **7.55:1** | 4.5:1 | Pass |
| light | `label.flex` | Auto every 60s | 12 | **7.55:1** | 4.5:1 | Pass |
| dark | `p.context-callout` | Contextual fields are ex | 12 | **8.09:1** | 4.5:1 | Pass |
| dark | `p.font-mono` | high | 10 | **8.53:1** | 4.5:1 | Pass |
| dark | `span.mono` | 1 | 11 | **8.53:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | Drift | 11 | **8.53:1** | 4.5:1 | Pass |
| dark | `p.font-mono` | low | 10 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | 1 | 11 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | Bias Check Passed | 12 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | department | 14 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | seniority | 14 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | job_title | 14 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | location | 14 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | nationality | 14 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | GET | 11 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | OK | 11 | **10.06:1** | 4.5:1 | Pass |
| dark | `span.font-mono` | API Online | 10 | **10.55:1** | 4.5:1 | Pass |
| dark | `p.mono` | 8 incidents detected in  | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.flex-1` | Brute Force | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.flex-1` | Data Exfiltration | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.flex-1` | Lateral Movement | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.flex-1` | Privilege Escalation | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `button.mono` | Mon 13(7) | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `button.mono` | Tue 14(1) | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `label.field-label` | Type | 11 | **10.94:1** | 4.5:1 | Pass |
| dark | `label.field-label` | Severity | 11 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.field-label` | Date | 11 | **10.94:1** | 4.5:1 | Pass |
| dark | `label.field-label` | Rows | 11 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 17:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.0 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u0_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 18:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.1 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u1_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 19:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.2 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u2_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 20:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.3 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u3_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 21:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.4 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u4_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 22:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.5 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u5_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 23:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.6 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u6_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 14 Jul, 00:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 10.0.0.7 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | u7_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.mono` | Showing 1–8 of 8 · one p | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | action | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 18:20:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `td.mono` | 13 Jul, 18:22:15 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.` | § Credential Access — Br | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.` | page 12 | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.mt-2` | Generate fresh attack co | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Generates 10,000 fresh e | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Regenerate the synthetic | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Replace the active log c | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Raise the threshold to s | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Upload a PDF playbook. I | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.field-label` | Appearance | 11 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.field-label` | Read aloud | 11 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.border-b` | Attributes the detection | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.text-sm` | d | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.text-sm` | s | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.text-sm` | j | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.text-sm` | l | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `span.text-sm` | n | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Every endpoint from the  | 14 | **10.94:1** | 4.5:1 | Pass |
| dark | `label.flex` | Auto every 60s | 12 | **10.94:1** | 4.5:1 | Pass |
| dark | `a.relative` | Reasoning | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.relative` | Chat Query | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.relative` | Admin | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.mono` | INC-brute_force_authenti | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.mono` | INC-data_exfiltration-00 | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.mono` | INC-lateral_movement-000 | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.mono` | INC-privilege_escalation | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.relative` | Threat Map | 14 | **11.47:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | Revoke Access | 12 | **11.47:1** | 4.5:1 | Pass |
| dark | `button.mono` | ▶ATK-0031 | 12 | **11.47:1** | 4.5:1 | Pass |
| dark | `button.mono` | ▶ATK-0046 | 12 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.text-xs` | Swagger ↗ | 12 | **11.47:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | POST | 11 | **11.47:1** | 4.5:1 | Pass |
| dark | `a.mono` | ‹ All incidents | 12 | **11.48:1** | 4.5:1 | Pass |
| dark | `p.font-mono` | medium | 10 | **13.06:1** | 4.5:1 | Pass |
| dark | `span.mono` | 1 | 11 | **13.06:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | PUT | 11 | **13.06:1** | 4.5:1 | Pass |
| light | `span.truncate` | All dates | 14 | **14.43:1** | 4.5:1 | Pass |
| dark | `p.panel-label` | Operations / Live | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `p.panel-label` | Reasoning Trace | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `span.panel-label` | Recommended | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `span.panel-label` | Confidence | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `dt.panel-label` | Department | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `dt.panel-label` | Seniority | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `p.panel-label` | System Configuration | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | Configuration | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | Seed | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | Event Set Size | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | JSONL File | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | Name (optional) | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | PDF File | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | LLM Endpoint | 11 | **14.76:1** | 4.5:1 | Pass |
| dark | `label.panel-label` | Refresh Interval (s) | 11 | **14.76:1** | 4.5:1 | Pass |
| light | `span.text-[1.05rem]` | ACIRO | 17 | **15.31:1** | 4.5:1 | Pass |
| light | `a.relative` | Threat Map | 14 | **15.31:1** | 4.5:1 | Pass |
| light | `a.relative` | Reasoning | 14 | **15.31:1** | 4.5:1 | Pass |
| light | `a.relative` | Admin | 14 | **15.31:1** | 4.5:1 | Pass |
| dark | `button.flex` | Incident ID↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Type↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Severity↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Detected↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Source IP↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Target↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Event ID↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Field↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Value↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| dark | `button.flex` | Timestamp↕ | 11 | **15.34:1** | 4.5:1 | Pass |
| light | `p.panel-label` | Operations / Live | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Incident ID↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Type↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Severity↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Detected↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Source IP↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Target↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `p.panel-label` | Reasoning Trace | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `span.panel-label` | Recommended | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `span.panel-label` | Confidence | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Event ID↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Field↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Value↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `button.flex` | Timestamp↕ | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `dt.panel-label` | Department | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `dt.panel-label` | Seniority | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `p.panel-label` | System Configuration | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | Configuration | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | Seed | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | Event Set Size | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | JSONL File | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | Name (optional) | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | PDF File | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | LLM Endpoint | 11 | **15.91:1** | 4.5:1 | Pass |
| light | `label.panel-label` | Refresh Interval (s) | 11 | **15.91:1** | 4.5:1 | Pass |
| dark | `h1.text-2xl` | Threat Map | 24 | **16.79:1** | 3:1 | Pass |
| dark | `button.inline-flex` | Pause live updates | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `p.mono` | 2 | 30 | **16.79:1** | 3:1 | Pass |
| dark | `h2.panel-title` | Incident Timeline | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | ‹ | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | › | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Incident Index | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | low | 11 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | medium | 11 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | high | 11 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.inline-flex` | critical | 11 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | ‹ Prev | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | Next › | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `h1.mono` | INC-brute_force_authenti | 24 | **16.79:1** | 3:1 | Pass |
| dark | `span.mono` | 95% | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Plain-Language Summary | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | Listen | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `p.px-4` | An external IP made many | 15 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Triggering IoCs (2) | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | View raw logs (2 events) | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `td.mono` | login_failed | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `td.mono` | login_success | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Playbook Citation | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `p.text-sm` | Federal IR Playbook | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Contextual Metadata | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `dd.mono` | Finance | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `dd.mono` | junior | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h1.text-2xl` | Admin Panel | 24 | **16.79:1** | 3:1 | Pass |
| dark | `h2.panel-title` | Chaos Engine v2 · Live T | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Chaos Engine | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Log Corpus | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Detector Confidence | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | 0.50 | 18 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Security Playbook | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | System Configuration | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `label.flex` | Enable notifications | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | Bias Proxy List · Read-O | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `h2.panel-title` | API Health · Swagger Con | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | Re-run Checks | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/bias-proxy-list | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/chaos-engine | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/chaos-engine/live-t | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `button.inline-flex` | Execute | 12 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/detectors | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/events/{event_id} | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/incidents | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/incidents/{incident | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/logs/load | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/playbooks | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/playbooks/{filename | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/query | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /api/system-config | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.mono` | /health | 14 | **16.79:1** | 4.5:1 | Pass |
| dark | `span.truncate` | All dates | 14 | **17.18:1** | 4.5:1 | Pass |
| dark | `span.text-[1.05rem]` | ACIRO | 17 | **17.61:1** | 4.5:1 | Pass |
| dark | `a.relative` | Threat Map | 14 | **17.61:1** | 4.5:1 | Pass |
| dark | `a.relative` | Reasoning | 14 | **17.61:1** | 4.5:1 | Pass |
| dark | `a.relative` | Admin | 14 | **17.61:1** | 4.5:1 | Pass |
| light | `h1.text-2xl` | Threat Map | 24 | **18.28:1** | 3:1 | Pass |
| light | `button.inline-flex` | Pause live updates | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `p.mono` | 2 | 30 | **18.28:1** | 3:1 | Pass |
| light | `h2.panel-title` | Incident Timeline | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | ‹ | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | › | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Incident Index | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | low | 11 | **18.28:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | medium | 11 | **18.28:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | high | 11 | **18.28:1** | 4.5:1 | Pass |
| light | `span.inline-flex` | critical | 11 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | ‹ Prev | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | Next › | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `h1.mono` | INC-brute_force_authenti | 24 | **18.28:1** | 3:1 | Pass |
| light | `span.mono` | 95% | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Plain-Language Summary | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | Listen | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `p.px-4` | An external IP made many | 15 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Triggering IoCs (2) | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | View raw logs (2 events) | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `td.mono` | login_failed | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `td.mono` | login_success | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Playbook Citation | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `p.text-sm` | Federal IR Playbook | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Contextual Metadata | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `dd.mono` | Finance | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `dd.mono` | junior | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h1.text-2xl` | Admin Panel | 24 | **18.28:1** | 3:1 | Pass |
| light | `h2.panel-title` | Chaos Engine v2 · Live T | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Chaos Engine | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Log Corpus | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Detector Confidence | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | 0.50 | 18 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Security Playbook | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | System Configuration | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `label.flex` | Enable notifications | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | Bias Proxy List · Read-O | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `h2.panel-title` | API Health · Swagger Con | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | Re-run Checks | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/bias-proxy-list | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/chaos-engine | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/chaos-engine/live-t | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `button.inline-flex` | Execute | 12 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/detectors | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/events/{event_id} | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/incidents | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/incidents/{incident | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/logs/load | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/playbooks | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/playbooks/{filename | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/query | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /api/system-config | 14 | **18.28:1** | 4.5:1 | Pass |
| light | `span.mono` | /health | 14 | **18.28:1** | 4.5:1 | Pass |

Every translucent surface meets its WCAG AA contrast threshold — consistent with the 2026-07-08 triage (all ≥ 4.5:1, minimum 4.99:1).
