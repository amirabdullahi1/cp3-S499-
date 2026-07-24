# Computed Contrast — translucent color-mix() surfaces (Item 3.6 supplement)

**Generated:** 2026-07-23T19:35:00Z · **Regenerate:** `npm run dev` then `node scripts/contrast-report.mjs`

axe-core reports these surfaces as *incomplete: color-contrast* because it will
not auto-compute contrast through `color-mix()`/translucent backgrounds. This
script resolves each such surface to real sRGB pixels (browser colour engine),
composites the stack down to the opaque page background, and computes the WCAG
ratio — turning the triage's hand-measured values into reproducible numbers.

## Result: 0 failures; lowest ratio 4.97:1 (threshold 4.5:1 normal / 3:1 large)

| Surface | Sample text | Font px | Ratio | Threshold | Result |
|---|---|---|---|---|---|
| `span.inline-flex` | critical | 11 | **4.97:1** | 4.5:1 | Pass |
| `span.mono` | critical | 10 | **5.68:1** | 4.5:1 | Pass |
| `p.font-mono` | critical | 10 | **5.77:1** | 4.5:1 | Pass |
| `span.` | earliest | 10 | **6.24:1** | 4.5:1 | Pass |
| `span.` | latest | 10 | **6.24:1** | 4.5:1 | Pass |
| `span.mono` | 8 matches | 12 | **6.24:1** | 4.5:1 | Pass |
| `p.mt-1.5` | Set to an Ollama or comp | 12 | **6.24:1** | 4.5:1 | Pass |
| `span.inline-flex` | high | 11 | **6.82:1** | 4.5:1 | Pass |
| `span.inline-flex` | low | 11 | **7.78:1** | 4.5:1 | Pass |
| `span.mono` | high | 10 | **8.4:1** | 4.5:1 | Pass |
| `p.font-mono` | high | 10 | **8.53:1** | 4.5:1 | Pass |
| `span.inline-flex` | medium | 11 | **9.59:1** | 4.5:1 | Pass |
| `span.mono` | low | 10 | **9.91:1** | 4.5:1 | Pass |
| `p.font-mono` | low | 10 | **10.06:1** | 4.5:1 | Pass |
| `span.mono` | department | 14 | **10.06:1** | 4.5:1 | Pass |
| `span.mono` | seniority | 14 | **10.06:1** | 4.5:1 | Pass |
| `span.mono` | job_title | 14 | **10.06:1** | 4.5:1 | Pass |
| `span.mono` | location | 14 | **10.06:1** | 4.5:1 | Pass |
| `span.mono` | nationality | 14 | **10.06:1** | 4.5:1 | Pass |
| `span.font-mono` | API Online | 10 | **10.55:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 17:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 18:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 19:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 20:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 21:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 22:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 13 Jul, 23:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `span.mono` | 14 Jul, 00:15:00 | 11 | **10.77:1** | 4.5:1 | Pass |
| `p.mono` | 8 incidents detected in  | 14 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 17:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.0 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u0_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 18:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.1 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u1_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 19:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.2 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u2_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 20:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.3 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u3_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 21:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.4 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u4_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 22:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.5 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u5_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 13 Jul, 23:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.6 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u6_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 14 Jul, 00:15:00 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | 10.0.0.7 | 12 | **10.94:1** | 4.5:1 | Pass |
| `td.mono` | u7_eng | 12 | **10.94:1** | 4.5:1 | Pass |
| `p.mt-2` | Generate fresh attack co | 14 | **10.94:1** | 4.5:1 | Pass |
| `p.text-sm` | Regenerate the synthetic | 14 | **10.94:1** | 4.5:1 | Pass |
| `p.text-sm` | Raise the threshold to s | 14 | **10.94:1** | 4.5:1 | Pass |
| `p.text-sm` | Upload a PDF playbook. I | 14 | **10.94:1** | 4.5:1 | Pass |
| `p.text-sm` | Replace the active log c | 14 | **10.94:1** | 4.5:1 | Pass |
| `p.border-b` | Attributes the detection | 14 | **10.94:1** | 4.5:1 | Pass |
| `span.text-sm` | d | 14 | **10.94:1** | 4.5:1 | Pass |
| `span.text-sm` | s | 14 | **10.94:1** | 4.5:1 | Pass |
| `span.text-sm` | j | 14 | **10.94:1** | 4.5:1 | Pass |
| `span.text-sm` | l | 14 | **10.94:1** | 4.5:1 | Pass |
| `span.text-sm` | n | 14 | **10.94:1** | 4.5:1 | Pass |
| `span.mono` | INC-brute_force_authenti | 12 | **11.3:1** | 4.5:1 | Pass |
| `span.mt-1.5` | View reasoning trace › | 11 | **11.3:1** | 4.5:1 | Pass |
| `span.mono` | INC-data_exfiltration-00 | 12 | **11.3:1** | 4.5:1 | Pass |
| `span.mono` | INC-lateral_movement-000 | 12 | **11.3:1** | 4.5:1 | Pass |
| `span.mono` | INC-privilege_escalation | 12 | **11.3:1** | 4.5:1 | Pass |
| `a.relative` | Reasoning | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.relative` | Chat Query | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.relative` | Admin | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.mono` | INC-brute_force_authenti | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.mono` | INC-data_exfiltration-00 | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.mono` | INC-lateral_movement-000 | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.mono` | INC-privilege_escalation | 14 | **11.47:1** | 4.5:1 | Pass |
| `a.relative` | Threat Map | 14 | **11.47:1** | 4.5:1 | Pass |
| `span.mono` | medium | 10 | **12.86:1** | 4.5:1 | Pass |
| `p.font-mono` | medium | 10 | **13.06:1** | 4.5:1 | Pass |
| `p.panel-label` | Operations / Live | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Incident Timeline | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Incident Index | 11 | **14.76:1** | 4.5:1 | Pass |
| `span.panel-label` | Type | 11 | **14.76:1** | 4.5:1 | Pass |
| `span.panel-label` | Severity | 11 | **14.76:1** | 4.5:1 | Pass |
| `p.panel-label` | System Configuration | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Chaos Engine | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | Configuration | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | Seed | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | Event Set Size | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Detector Confidence | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Security Playbook | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | Name (optional) | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | PDF File | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Log Corpus | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | JSONL File | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | System Configuration | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | LLM Endpoint | 11 | **14.76:1** | 4.5:1 | Pass |
| `label.panel-label` | Refresh Interval (s) | 11 | **14.76:1** | 4.5:1 | Pass |
| `h2.panel-label` | Bias Proxy List · Read-O | 11 | **14.76:1** | 4.5:1 | Pass |
| `th.px-4` | Incident ID | 11 | **15.34:1** | 4.5:1 | Pass |
| `th.px-4` | Type | 11 | **15.34:1** | 4.5:1 | Pass |
| `th.px-4` | Severity | 11 | **15.34:1** | 4.5:1 | Pass |
| `th.px-4` | Detected | 11 | **15.34:1** | 4.5:1 | Pass |
| `th.px-4` | Source IP | 11 | **15.34:1** | 4.5:1 | Pass |
| `th.px-4` | Target | 11 | **15.34:1** | 4.5:1 | Pass |
| `h1.text-2xl` | Threat Map | 24 | **16.79:1** | 3:1 | Pass |
| `button.inline-flex` | Pause live updates | 12 | **16.79:1** | 4.5:1 | Pass |
| `p.mono` | 2 | 30 | **16.79:1** | 3:1 | Pass |
| `caption.sr-only` | Detected incidents match | 14 | **16.79:1** | 4.5:1 | Pass |
| `h1.text-2xl` | Admin Panel | 24 | **16.79:1** | 3:1 | Pass |
| `span.mono` | 0.50 | 18 | **16.79:1** | 4.5:1 | Pass |
| `label.flex` | Enable notifications | 14 | **16.79:1** | 4.5:1 | Pass |
| `span.text-[1.05rem]` | ACIRO | 17 | **17.61:1** | 4.5:1 | Pass |
| `a.relative` | Threat Map | 14 | **17.61:1** | 4.5:1 | Pass |
| `a.relative` | Admin | 14 | **17.61:1** | 4.5:1 | Pass |
| `h1.` | This page couldn’t load | 24 | **17.93:1** | 3:1 | Pass |
| `p.` | Reload to try again, or  | 14 | **17.93:1** | 4.5:1 | Pass |
| `button.` | Back | 14 | **17.93:1** | 4.5:1 | Pass |

Every translucent surface meets its WCAG AA contrast threshold — consistent with the 2026-07-08 triage (all ≥ 4.5:1, minimum 4.99:1).
