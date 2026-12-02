# WFD Asset Scanner v1.3.5

Pilot only. No real department data without approval. Netlify static site and serverless scan function. Set OPENAI_API_KEY and WFD_SCAN_ACCESS_CODE (random at least 24 characters) as secret live environment variables; optional OPENAI_VISION_MODEL defaults to gpt-5.4-mini. No credentials in code. AI is disabled server-side until both secrets exist. Up to three images per request; one call, 4000 maximum output tokens, configured domain rate limit 10/minute (verify enforcement on hosting plan). Shared code is pilot access only, not Microsoft 365 identity or a hard spend cap. No API response storage requested; provider retention policies still apply. Verify all suggested fields. Browser OCR and Excel export remain. ESO mapping not validated. Back up local inventory before update.

Deployment setup: after changing secret environment variables, trigger a fresh production deployment before testing AI scanning. Never include secret values in source code or screenshots.

Pilot access code rotation: save the new secret in Netlify, redeploy production, and enter the new code in the scanner. Do not retain old codes in documentation.

Version 1.3.1: original-detail vision, low reasoning effort, Globe row-specific instructions, serial caption cross-check, field validation and review highlighting. Model override remains optional; actual vision accuracy and cost must be tested on approved samples. No automatic second paid call.

Version 1.3.2: adaptive JPEG quality and resolution for AI uploads; per-photo budget based on photo count, aggregate payload guard and explicit HTTP 413 message. Existing source-photo compression, local records, authentication and OCR are unchanged. Browser photo handling and live AI require testing.

Version 1.3.3: normalize manufacturer aliases; one original plus overlapping top and bottom crop views for single-photo AI scans (same request, within existing byte budget). Optional browser-native linear barcode disagreement check when supported; no assumption of availability on iPhone. Serial and style still require human review. No separate OCR comparison is executed automatically. Extra image views may increase AI input cost. Live photo tests pending.

Version 1.3.4: 24-hour server-signed HttpOnly Secure SameSite=Strict session cookie. Shared access code required only to unlock; not persisted in browser storage. Unlock requires approved test-data consent. Status and lock actions do not call OpenAI. Lock clears current browser cookie; rotating access code invalidates all existing signed sessions. Stateless bearer sessions cannot individually revoke a copied token before expiration; not device-bound identity. Browser cookie persistence may vary by installed app/browser. No new environment variables. Existing rate limit applies to all actions. Live phone testing required.

Version 1.3.5: confirmed field rules for Globe garments and footwear, LION TAG names and ambiguous garment classification, Motorola battery SN and manufacturer, optional radio/battery manufacture date, compact Globe footwear size normalization with review warning, and adjusted image crops. Retains 24-hour access. One distinct asset per record; multi-asset extraction not implemented. Actual photo accuracy requires regression tests. Unidentified handwritten markings remain unconfirmed.
