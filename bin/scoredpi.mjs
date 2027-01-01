#!/usr/bin/env node
/**
 * ScoreDPI POSIX CLI (v1.0.0)
 * Commands:
 *   scoredpi dpi     [--rastral rastral-3] [--paper concert-9x12] [--engine audiveris] [--dpi 300] [--preset piano-henle-3] [--cue-notes] [--dense-beams] [--bitonal] [--format text|json]
 *   scoredpi audit   [<file> | --stdin | --preset clean-400dpi-gray-png] [--rastral rastral-3] [--paper concert-9x12] [--engine audiveris] [--skew 0] [--format text|json]
 *   scoredpi batch   [--pages 48] [--dpi 400] [--paper concert-9x12] [--archive-format gray-8bit-png] [--scanner flatbed-manual] [--format text|json]
 *   scoredpi profile [--rastral rastral-3] [--paper concert-9x12] [--engine audiveris] [--dpi 300] [--target sane|image-capture|vuescan] [--archive-format gray-8bit-png] [--out <file>] [--format text|json]
 */
import fs from "node:fs";
import path from "node:path";
import {
  ENGINE_VERSION,
  STUDIO_PRESETS,
  FLIGHTCHECK_SPECIMENS,
  calculateStaffScanDpi,
  auditScoreImageReadiness,
  estimateArchiveBatchStorage,
  compileScannerProfile
} from "../src/core.mjs";

function printHelp() {
  process.stdout.write([
    `ScoreDPI CLI v${ENGINE_VERSION} — Offline Sheet Music Scan DPI & OMR Preflight`,
    "",
    "USAGE:",
    "  scoredpi dpi     [options]",
    "  scoredpi audit   [<image-file> | --stdin | --preset <id>] [options]",
    "  scoredpi batch   [options]",
    "  scoredpi profile [options]",
    "",
    "COMMON OPTIONS:",
    "  --format text|json         Output format (default: text)",
    "  --preset <id>              Studio preset (piano-henle-3, orchestral-part-5, pocket-miniature-8)",
    "                             or audit specimen (clean-400dpi-gray-png, phone-150dpi-420-jpeg, keystone-pocket-110dpi-jpeg)",
    "  --rastral <id>             rastral-0 .. rastral-8 (default: rastral-3)",
    "  --paper <id>               concert-9x12 | octavo | a4 | us-letter | b4-orchestral | pocket",
    "  --engine <id>              audiveris | photoscore | smartscore | musescore",
    "  --dpi <number>             Evaluate or lock specific scanner DPI",
    "  --cue-notes                Account for 65-72% cue staves",
    "  --dense-beams              Account for dense 16th/32nd beaming",
    "  --bitonal                  Account for 1-bit B&W thresholding",
    "  --pages <n>                Batch page count (default: 48)",
    "  --archive-format <id>      gray-8bit-png | bitonal-1bit-g4-tiff | gray-8bit-uncompressed-tiff | rgb-24bit-archival-tiff",
    "  --scanner <id>             flatbed-manual | overhead-book | adf-simplex | adf-duplex",
    "  --target <id>              sane | image-capture | vuescan",
    "  --skew <deg>               Reported rotation skew in degrees",
    "  --out <file>               Write compiled profile to file",
    "  --stdin                    Read binary PNG/JPEG bytes or JSON metadata from stdin",
    "  -h, --help                 Show this help message",
    ""
  ].join("\n"));
}

function parseArgs(argv) {
  const args = { _: [], flags: {} };
  for (let i = 0; i < argv.length; i++) {
    const token = argv[i];
    if (token === "-h" || token === "--help") {
      args.flags.help = true;
    } else if (token.startsWith("--")) {
      const key = token.slice(2);
      const eq = key.indexOf("=");
      if (eq !== -1) {
        args.flags[key.slice(0, eq)] = key.slice(eq + 1);
      } else {
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("--")) {
          args.flags[key] = next;
          i++;
        } else {
          args.flags[key] = true;
        }
      }
    } else {
      args._.push(token);
    }
  }
  return args;
}

function readStdinBuffer() {
  return new Promise((resolve, reject) => {
    const chunks = [];
    process.stdin.on("data", (c) => chunks.push(c));
    process.stdin.on("end", () => resolve(Buffer.concat(chunks)));
    process.stdin.on("error", reject);
  });
}

function formatDpiText(res) {
  const s = res.selected;
  const lines = [
    `ScoreDPI v${res.version} — Staff Pixel & Scanner DPI Report`,
    `Score:          ${res.rastral.label} (interline ${res.rastral.interlineMm} mm) · ${res.paperFormat.label}`,
    `OMR Target:     ${res.omrEngine.label} (min ${res.omrEngine.minPxPerInterline} / optimal ${res.omrEngine.optimalPxPerInterline} px/space)`,
    `Recommended:    ${res.thresholds.recommendedDpi} DPI (min ${res.thresholds.minimumDpi} DPI · archival ${res.thresholds.archivalDpi} DPI)`,
    `Evaluated:      ${s.dpi} DPI -> ${s.pxPerInterline} px/interline · ${s.staffHeightPx} px staff · Status: ${s.status}`,
    `Micro-Geometry: Staff line ${s.staffLineThicknessPx} px · 16th-beam gap ${s.sixteenthBeamGapPx} px · Page ${s.pageWidthPx}x${s.pageHeightPx} px (${s.megapixels} MP)`,
    `Flatbed Note:   ${res.flatbedWarning}`,
    `Summary:        ${s.summary}`,
    "",
    "OMR Engine Verdicts:"
  ];
  for (const row of s.engineMatrix) {
    lines.push(`  - ${row.label.padEnd(22)} ${row.verdict.padEnd(9)} (target ${row.optimalPxPerInterline} px/space)`);
  }
  return lines.join("\n") + "\n";
}

function formatAuditText(res) {
  const m = res.metadata;
  const lines = [
    `ScoreDPI v${res.version} — OMR Image Flightcheck`,
    `File:       ${res.filename} (${m.format.toUpperCase()}, ${m.widthPx}x${m.heightPx} px, ${m.bitDepth}-bit ${m.colorType})`,
    `Density:    ${m.effectiveDpiX}x${m.effectiveDpiY} DPI (source: ${m.dpiSource}) · Chroma: ${m.chromaSubsampling}`,
    `Metrology:  ${res.metrology.estimatedPxPerInterline} px/interline on ${res.metrology.rastralLabel} · Rec: ${res.metrology.recommendedDpi} DPI`,
    `Readiness:  ${res.readinessScore}/100 · Verdict: ${res.verdict}`,
    `SHA-256:    ${res.sha256}`,
    ""
  ];
  if (res.issues.length === 0) {
    lines.push("Issues:     None — cleared for OMR import.");
  } else {
    lines.push(`Issues (${res.issues.length}):`);
    for (const iss of res.issues) {
      lines.push(`  [${iss.severity.toUpperCase()}] ${iss.code}: ${iss.message}`);
    }
  }
  lines.push("", "Remediation:");
  for (const step of res.remediationSteps) {
    lines.push(`  * ${step}`);
  }
  return lines.join("\n") + "\n";
}

function formatBatchText(res) {
  const lines = [
    `ScoreDPI v${res.version} — Archival Batch Storage & Time Estimate`,
    `Batch:      ${res.inputs.pageCount} pages · ${res.inputs.paperLabel} @ ${res.inputs.dpi} DPI (${res.geometry.widthPx}x${res.geometry.heightPx} px)`,
    `Selected:   ${res.selected.label} -> ${res.selected.mbPerPage} MB/page · ${res.selected.totalGb} GB (${res.selected.totalMb} MB) total`,
    `Scanner:    ${res.inputs.scannerLabel} -> ${res.timeEstimate.secondsPerPage} s/page · ${res.timeEstimate.totalMinutes} min (${res.timeEstimate.totalHours} hr)`,
    "",
    "Format Comparison:"
  ];
  for (const row of res.formatComparison) {
    lines.push(`  - ${row.label.padEnd(28)} ${String(row.mbPerPage).padStart(6)} MB/pg | ${String(row.totalGb).padStart(6)} GB total`);
  }
  if (res.recommendedBitonalWarning) {
    lines.push("", res.recommendedBitonalWarning);
  }
  return lines.join("\n") + "\n";
}

async function main() {
  const parsed = parseArgs(process.argv.slice(2));
  const cmd = parsed._[0];
  const flags = parsed.flags;
  const outFormat = String(flags.format || "text").toLowerCase();

  if (!cmd || flags.help) {
    printHelp();
    return 0;
  }

  if (cmd === "dpi") {
    const preset = flags.preset && STUDIO_PRESETS[flags.preset] ? STUDIO_PRESETS[flags.preset] : null;
    const res = calculateStaffScanDpi({
      rastralId: flags.rastral || preset?.rastralId || "rastral-3",
      customStaffHeightMm: flags["staff-mm"] ? Number(flags["staff-mm"]) : undefined,
      paperFormatId: flags.paper || preset?.paperFormatId || "concert-9x12",
      omrEngine: flags.engine || preset?.omrEngine || "audiveris",
      dpi: flags.dpi ? Number(flags.dpi) : preset?.previewDpi,
      hasCueNotes: Boolean(flags["cue-notes"] || preset?.hasCueNotes),
      denseBeams: Boolean(flags["dense-beams"] || preset?.denseBeams),
      bitonalTarget: Boolean(flags.bitonal)
    });
    process.stdout.write(outFormat === "json" ? JSON.stringify(res, null, 2) + "\n" : formatDpiText(res));
    return 0;
  }

  if (cmd === "audit") {
    const fileArg = parsed._[1];
    let payload = {
      rastralId: flags.rastral,
      paperFormatId: flags.paper,
      omrEngine: flags.engine || "audiveris",
      skewDeg: flags.skew !== undefined ? Number(flags.skew) : undefined
    };

    if (flags.preset && FLIGHTCHECK_SPECIMENS[flags.preset]) {
      payload.preset = flags.preset;
    } else if (flags.stdin) {
      const buf = await readStdinBuffer();
      if (buf.length > 0 && buf[0] === 0x7b) {
        const meta = JSON.parse(buf.toString("utf8"));
        payload = { ...meta, ...payload };
      } else {
        payload.bytes = new Uint8Array(buf);
        payload.filename = flags.filename || "stdin-image";
      }
    } else if (fileArg) {
      const resolved = path.resolve(fileArg);
      const buf = fs.readFileSync(resolved);
      payload.bytes = new Uint8Array(buf);
      payload.filename = path.basename(resolved);
    } else if (flags.width && flags.height) {
      payload.widthPx = Number(flags.width);
      payload.heightPx = Number(flags.height);
      payload.dpiX = flags.dpi ? Number(flags.dpi) : undefined;
      payload.dpiY = flags.dpi ? Number(flags.dpi) : undefined;
      payload.format = flags["img-format"] || "png";
    } else {
      payload.preset = "phone-150dpi-420-jpeg";
    }

    const res = auditScoreImageReadiness(payload);
    process.stdout.write(outFormat === "json" ? JSON.stringify(res, null, 2) + "\n" : formatAuditText(res));
    return 0;
  }

  if (cmd === "batch") {
    const preset = flags.preset && STUDIO_PRESETS[flags.preset] ? STUDIO_PRESETS[flags.preset] : null;
    const res = estimateArchiveBatchStorage({
      pageCount: flags.pages ? Number(flags.pages) : preset?.pages || 48,
      dpi: flags.dpi ? Number(flags.dpi) : preset?.previewDpi || 400,
      paperFormatId: flags.paper || preset?.paperFormatId || "concert-9x12",
      formatId: flags["archive-format"] || "gray-8bit-png",
      scannerType: flags.scanner || "flatbed-manual"
    });
    process.stdout.write(outFormat === "json" ? JSON.stringify(res, null, 2) + "\n" : formatBatchText(res));
    return 0;
  }

  if (cmd === "profile") {
    const preset = flags.preset && STUDIO_PRESETS[flags.preset] ? STUDIO_PRESETS[flags.preset] : null;
    const res = compileScannerProfile({
      rastralId: flags.rastral || preset?.rastralId || "rastral-3",
      paperFormatId: flags.paper || preset?.paperFormatId || "concert-9x12",
      omrEngine: flags.engine || preset?.omrEngine || "audiveris",
      dpi: flags.dpi ? Number(flags.dpi) : preset?.previewDpi,
      formatId: flags["archive-format"] || "gray-8bit-png",
      targetTool: flags.target || "sane",
      scannerDevice: flags.device,
      outputPrefix: flags.prefix || "score-page",
      hasCueNotes: Boolean(flags["cue-notes"] || preset?.hasCueNotes),
      denseBeams: Boolean(flags["dense-beams"] || preset?.denseBeams)
    });

    if (flags.out) {
      const outPath = path.resolve(flags.out);
      fs.mkdirSync(path.dirname(outPath), { recursive: true });
      fs.writeFileSync(outPath, res.primary.content, "utf8");
    }

    if (outFormat === "json") {
      process.stdout.write(JSON.stringify(res, null, 2) + "\n");
    } else {
      process.stdout.write(res.primary.content);
    }
    return 0;
  }

  process.stderr.write(`Unknown command: ${cmd}\nRun 'scoredpi --help' for usage.\n`);
  return 1;
}

main()
  .then((code) => {
    process.exitCode = code;
  })
  .catch((err) => {
    process.stderr.write(`Error: ${err.message}\n`);
    process.exitCode = 1;
  });
