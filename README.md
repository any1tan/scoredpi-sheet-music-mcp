# ScoreDPI Sheet Music Scan DPI & OMR Preflight MCP (Open-Core MIT)

Zero-dependency offline **Rastral `#0`–`#8` staff-height optical DPI calibrator**, **pure-JS binary PNG (`IHDR`/`pHYs`) and JPEG (`SOF0`/`SOF2`/`JFIF`/`EXIF`) OMR flightcheck auditor**, **archival batch storage & sweep-time estimator**, and **SANE `scanimage` / macOS Image Capture / VueScan `.ini` profile compiler** with a POSIX CLI and a `stdio` JSON-RPC 2.0 MCP server.

Zero external network requests. Zero runtime npm packages. Zero telemetry. Pure ES Modules for Node.js `>= 20`.

## Open-Core (MIT Free) vs. ScoreDPI Studio Pro (`$19` One-Time Instant ZIP)

| Edition & Capability | Open-Core MIT (This Repo — `$0`) | [ScoreDPI Studio Pro (`$19` One-Time ZIP)](https://ko-fi.com/s/e9d6de16b0) |
| --- | --- | --- |
| Rastral `#0`–`#8` optical DPI calibrator, binary PNG/JPEG OMR flightcheck & scanner profile compiler (`CLI` + `stdio` MCP) | Included (`MIT`) | Included (`MIT`) |
| Deterministic verification suite (`node --test tests/scoredpi.test.mjs`) & local CI automation | Included | Included |
| Offline HTML5 Score Preflight Studio (`connect-src 'none'`) + Chrome/Firefox MV3 Extension + Priority Rastral/OMR Presets | — | **Included in Instant `.ZIP`** |
| Checkout & Terms | Free (`git clone`) | **[1-Click `$19` Instant Download](https://ko-fi.com/s/e9d6de16b0)** (Card, Apple Pay & PayPal · No Subscription) |

> **Direct `$19` Instant Checkout:** **[Download ScoreDPI Studio Pro (`$19` One-Time `.ZIP`)](https://ko-fi.com/s/e9d6de16b0)** — Offline HTML5 Studio + Chrome/Firefox MV3 Extension + Priority Presets · All bundles: **[ko-fi.com/1tanany/shop](https://ko-fi.com/1tanany/shop)**

---

## Features

1. **Rastral `#0`–`#8` Staff-Height & Optical DPI Calibrator (`calculateStaffScanDpi` in `src/core.mjs`)**
   - Maps Rastral `#0` (`9.2 mm`) through `#8` (`3.7 mm`) staff heights, 6 standard sheet-music paper formats (`Concert 9×12"`, `Octavo`, `A4`, `US Letter`, `B4 Orchestral`, `Pocket`), cue-note staves (`0.65–0.72x`), dense 16th/32nd beaming, and 1-bit bitonal targets onto standard optical scanner detents (`300 / 400 / 600 / 1200 DPI`).
   - Evaluates exact `px/interline`, staff-line pixel thickness (`0.13` space), 16th-note beam gap (`0.25` space), and enforces the `< 4.5 px/interline` hard beam-merge Nyquist collapse floor across **Audiveris 5.x**, **PhotoScore Ultimate**, **SmartScore 64**, and **MuseScore PDF Import**.

2. **Pure-JS Binary PNG & JPEG OMR Flightcheck (`auditScoreImageReadiness`)**
   - Parses binary `PNG (IHDR + pHYs)` and `JPEG (SOF0/SOF2 + JFIF + EXIF APP1)` headers directly in memory with zero native bindings.
   - Scores scanned pages from `0` to `100` (`READY`, `NEEDS_PREFLIGHT`, `OMR_BLOCKED`) by catching sub-300 DPI captures, `< 4.5 px/interline` collapse, `4:2:0` chroma subsampling mosquito-noise risk, anisotropic X/Y DPI stretch, aspect-ratio keystone distortion, missing physical resolution tags, low-DPI 1-bit breakage, and page skew, with FIPS 180-4 SHA-256 digests.

3. **Archival Batch Storage & Scan-Time Estimator (`estimateArchiveBatchStorage`)**
   - Compares per-page and full-archive sizes across **8-bit Grayscale PNG**, **1-bit CCITT Group 4 TIFF**, **8-bit Uncompressed TIFF**, and **24-bit RGB Archival TIFF** alongside flatbed, overhead V-cradle, and simplex/duplex ADF sweep times.

4. **Scanner Profile Compiler (`compileScannerProfile`)**
   - Compiles ready-to-run `SANE scanimage` bash scripts, macOS Image Capture step guides, and `VueScan .ini` profiles with Auto-Enhance/Descreen disabled and JPEG output turned off.

## Stdio JSON-RPC 2.0 MCP Server (`src/mcp-server.mjs`)

Exposes 4 deterministic tools: `calculate_staff_scan_dpi`, `audit_score_image_readiness`, `estimate_archive_batch_storage`, and `compile_scanner_profile`.

```json
{
  "mcpServers": {
    "scoredpi": {
      "command": "node",
      "args": ["./src/mcp-server.mjs"]
    }
  }
}
```

## POSIX CLI (`bin/scoredpi.mjs`)

```bash
./bin/scoredpi.mjs dpi --preset pocket-miniature-8 --format text
./bin/scoredpi.mjs audit --preset phone-150dpi-420-jpeg --format text
./bin/scoredpi.mjs batch --pages 120 --dpi 400 --paper b4-orchestral --archive-format gray-8bit-png
./bin/scoredpi.mjs profile --preset orchestral-part-5 --target vuescan --out ./orchestral-vuescan.ini
```

## Run Tests

Requires Node.js `>= 20`:

```bash
npm test
```

## Technical Specification & Companion Tools

- **Full Formal Spec & Python 3 Verifier (DR-96 Gist #52):** [Rastral Staff Metrology, Scanner Optical DPI Nyquist Limits & OMR MusicXML Binarization Spec](https://gist.github.com/any1tan/890fe23fb6f222ce7127b7b0a6d2c6e4)
- **Audio Harmony & Key Detection Tool:** [Chord Finder From Audio](https://chordfinderfromaudio.com/)
- **ScoreDPI Studio Pro (`$19` One-Time Instant `.ZIP` — Offline HTML5 Studio + Chrome/Firefox MV3 Extension + Priority Presets):** [https://ko-fi.com/s/e9d6de16b0](https://ko-fi.com/s/e9d6de16b0)
- **Offline Pro Companions & Desktop Packs:** [Any1Tan Ko-fi Shop](https://ko-fi.com/1tanany/shop)

## License

MIT License — see [`LICENSE`](./LICENSE).
