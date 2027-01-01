import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  ENGINE_VERSION,
  RASTRAL_CATALOG,
  PAPER_FORMATS,
  OMR_ENGINES,
  ARCHIVE_FORMATS,
  SCANNER_SPEED_PROFILES,
  STUDIO_PRESETS,
  FLIGHTCHECK_SPECIMENS,
  sha256Hex,
  sha256HexBytes,
  calculateStaffScanDpi,
  buildSyntheticPngSpecimen,
  buildSyntheticJpegSpecimen,
  parsePngHeader,
  parseJpegHeader,
  auditScoreImageReadiness,
  estimateArchiveBatchStorage,
  compileScannerProfile
} from "../src/core.mjs";
import { handleJsonRpcMessage, MCP_TOOLS } from "../src/mcp-server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");
const CLI_PATH = path.join(ROOT, "bin", "scoredpi.mjs");
const MCP_PATH = path.join(ROOT, "src", "mcp-server.mjs");

// Helper: build a minimal JPEG with EXIF APP1 resolution tag (little-endian or big-endian)
function buildExifJpeg({ widthPx = 2550, heightPx = 3300, dpiX = 300, dpiY = 300, littleEndian = true, unit = 2 } = {}) {
  const soi = new Uint8Array([0xff, 0xd8]);
  // EXIF payload: "Exif\0\0" (6) + TIFF header (8) + IFD0 count (2) + 3 entries (36) + nextIFD (4) + 2 rationals (16) = 72 bytes
  const exif = new Uint8Array(72);
  exif.set([0x45, 0x78, 0x69, 0x66, 0x00, 0x00], 0);
  const tiff = 6;
  exif[tiff] = littleEndian ? 0x49 : 0x4d;
  exif[tiff + 1] = littleEndian ? 0x49 : 0x4d;
  const v = new DataView(exif.buffer);
  v.setUint16(tiff + 2, 42, littleEndian);
  v.setUint32(tiff + 4, 8, littleEndian); // IFD0 offset from TIFF start

  const ifd = tiff + 8;
  v.setUint16(ifd, 3, littleEndian); // 3 entries

  // Entry 0: XResolution (0x011A), type 5 (RATIONAL), count 1, offset 50
  v.setUint16(ifd + 2, 0x011a, littleEndian);
  v.setUint16(ifd + 4, 5, littleEndian);
  v.setUint32(ifd + 6, 1, littleEndian);
  v.setUint32(ifd + 10, 50, littleEndian);

  // Entry 1: YResolution (0x011B), type 5 (RATIONAL), count 1, offset 58
  v.setUint16(ifd + 14, 0x011b, littleEndian);
  v.setUint16(ifd + 16, 5, littleEndian);
  v.setUint32(ifd + 18, 1, littleEndian);
  v.setUint32(ifd + 22, 58, littleEndian);

  // Entry 2: ResolutionUnit (0x0128), type 3 (SHORT), count 1, value unit
  v.setUint16(ifd + 26, 0x0128, littleEndian);
  v.setUint16(ifd + 28, 3, littleEndian);
  v.setUint32(ifd + 30, 1, littleEndian);
  v.setUint16(ifd + 34, unit, littleEndian);

  // Next IFD = 0
  v.setUint32(ifd + 38, 0, littleEndian);

  // Rational X & Y at tiff + 50 and tiff + 58
  v.setUint32(tiff + 50, dpiX, littleEndian);
  v.setUint32(tiff + 54, 1, littleEndian);
  v.setUint32(tiff + 58, dpiY, littleEndian);
  v.setUint32(tiff + 62, 1, littleEndian);

  const app1 = new Uint8Array(4 + exif.length);
  app1[0] = 0xff; app1[1] = 0xe1;
  app1[2] = ((exif.length + 2) >>> 8) & 0xff;
  app1[3] = (exif.length + 2) & 0xff;
  app1.set(exif, 4);

  const sof = new Uint8Array([
    0xff, 0xc0, 0x00, 0x0b, 8,
    (heightPx >>> 8) & 0xff, heightPx & 0xff,
    (widthPx >>> 8) & 0xff, widthPx & 0xff,
    1, 1, 0x11, 0
  ]);
  const eoi = new Uint8Array([0xff, 0xd9]);
  const out = new Uint8Array(soi.length + app1.length + sof.length + eoi.length);
  let off = 0;
  for (const part of [soi, app1, sof, eoi]) {
    out.set(part, off);
    off += part.length;
  }
  return out;
}

// ============================================================================
// 1. Core Integrity & SHA-256 Tests
// ============================================================================
test("01. Engine version and catalogs are complete", () => {
  assert.equal(ENGINE_VERSION, "1.0.0");
  assert.equal(Object.keys(RASTRAL_CATALOG).length, 9);
  assert.equal(Object.keys(PAPER_FORMATS).length, 6);
  assert.equal(Object.keys(OMR_ENGINES).length, 4);
  assert.equal(Object.keys(ARCHIVE_FORMATS).length, 4);
  assert.equal(Object.keys(SCANNER_SPEED_PROFILES).length, 4);
  assert.equal(Object.keys(STUDIO_PRESETS).length, 3);
  assert.equal(Object.keys(FLIGHTCHECK_SPECIMENS).length, 3);
});

test("02. Pure-JS SHA-256 matches FIPS 180-4 test vectors", () => {
  assert.equal(
    sha256Hex(""),
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  );
  assert.equal(
    sha256Hex("abc"),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
  assert.equal(
    sha256HexBytes(new Uint8Array([0x61, 0x62, 0x63])),
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  );
});

// ============================================================================
// 2. Rastral Staff-Height & DPI Calibrator Tests
// ============================================================================
test("03. Rastral #0 (9.2 mm) at 300 DPI yields 27.17 px/interline and recommends 300 DPI", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-0", dpi: 300 });
  assert.equal(r.rastral.staffHeightMm, 9.2);
  assert.equal(r.rastral.interlineMm, 2.3);
  assert.equal(r.thresholds.recommendedDpi, 300);
  assert.equal(r.selected.pxPerInterline, 27.17);
  assert.equal(r.selected.status, "OPTIMAL");
});

test("04. Rastral #3 (7.0 mm) Piano Urtext at 300 DPI yields 20.67 px/interline", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-3", paperFormatId: "concert-9x12", dpi: 300 });
  assert.equal(r.selected.pxPerInterline, 20.67);
  assert.equal(r.selected.staffHeightPx, 82.68);
  assert.equal(r.selected.pageWidthPx, 2700);
  assert.equal(r.selected.pageHeightPx, 3600);
  assert.equal(r.selected.status, "OPTIMAL");
});

test("05. Rastral #5 (5.5 mm) Orchestral Part recommends 400 DPI for Audiveris", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-5", paperFormatId: "b4-orchestral", omrEngine: "audiveris" });
  assert.equal(r.thresholds.recommendedDpi, 400);
  assert.equal(r.selected.dpi, 400);
  assert.equal(r.selected.pxPerInterline, 21.65);
  assert.equal(r.selected.status, "OPTIMAL");
});

test("06. Rastral #8 (3.7 mm) Pocket Miniature at 300 DPI is MARGINAL and recommends 600 DPI", () => {
  const r300 = calculateStaffScanDpi({ rastralId: "rastral-8", paperFormatId: "pocket", dpi: 300 });
  assert.equal(r300.selected.pxPerInterline, 10.93);
  assert.equal(r300.selected.status, "MARGINAL");
  assert.equal(r300.thresholds.recommendedDpi, 600);

  const r600 = calculateStaffScanDpi({ rastralId: "rastral-8", paperFormatId: "pocket", dpi: 600 });
  assert.equal(r600.selected.pxPerInterline, 21.85);
  assert.equal(r600.selected.status, "OPTIMAL");
});

test("07. Hard < 4.5 px/interline collapse triggers FAIL and CRITICAL beam risk", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-8", dpi: 110 });
  assert.ok(r.selected.pxPerInterline < 4.5);
  assert.equal(r.selected.status, "FAIL");
  assert.equal(r.selected.beamSeparationRisk, "CRITICAL");
});

test("08. Cue notes on Rastral #8 at 150 DPI collapse cue interline below 4.5 px", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-8", dpi: 150, hasCueNotes: true });
  assert.ok(r.selected.cuePxPerInterline < 4.5);
  assert.equal(r.selected.status, "FAIL");
});

test("09. Dense beams & 1-bit bitonal target elevate recommended DPI on Rastral #6", () => {
  const base = calculateStaffScanDpi({ rastralId: "rastral-6", omrEngine: "audiveris" });
  const boosted = calculateStaffScanDpi({ rastralId: "rastral-6", omrEngine: "audiveris", denseBeams: true, bitonalTarget: true });
  assert.ok(boosted.thresholds.rawOptimalDpi > base.thresholds.rawOptimalDpi);
  assert.equal(boosted.thresholds.recommendedDpi, 600);
});

test("10. Custom staff height mm overrides catalog rastral cleanly", () => {
  const r = calculateStaffScanDpi({ customStaffHeightMm: 4.0, dpi: 600 });
  assert.equal(r.rastral.staffHeightMm, 4);
  assert.equal(r.rastral.interlineMm, 1);
  assert.equal(r.selected.pxPerInterline, 23.62);
});

test("11. All 4 OMR engines are evaluated in engineMatrix", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-4", dpi: 300 });
  assert.equal(r.selected.engineMatrix.length, 4);
  const ids = r.selected.engineMatrix.map((e) => e.engineId);
  assert.deepEqual(ids, ["audiveris", "photoscore", "smartscore", "musescore"]);
});

test("12. SmartScore has lower optimal px threshold than Audiveris", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-5", dpi: 300 });
  const aud = r.selected.engineMatrix.find((x) => x.engineId === "audiveris");
  const sm = r.selected.engineMatrix.find((x) => x.engineId === "smartscore");
  assert.ok(sm.optimalPxPerInterline < aud.optimalPxPerInterline);
});

test("13. DPI ladder contains exact 5 optical steps 150/300/400/600/1200", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-3" });
  assert.deepEqual(r.dpiLadder.map((x) => x.dpi), [150, 300, 400, 600, 1200]);
});

test("14. Flatbed warning flags oversized Concert 9x12 and B4 but clears A4 & Pocket", () => {
  const c = calculateStaffScanDpi({ paperFormatId: "concert-9x12" });
  const b4 = calculateStaffScanDpi({ paperFormatId: "b4-orchestral" });
  const a4 = calculateStaffScanDpi({ paperFormatId: "a4" });
  const pk = calculateStaffScanDpi({ paperFormatId: "pocket" });
  assert.match(c.flatbedWarning, /exceeds standard A4\/Letter/);
  assert.match(b4.flatbedWarning, /exceeds standard A4\/Letter/);
  assert.match(a4.flatbedWarning, /fits standard A4\/Letter/);
  assert.match(pk.flatbedWarning, /fits standard A4\/Letter/);
});

test("15. Micro-geometry preserves Gould 0.13 line and 0.25 beam-gap ratios", () => {
  const r = calculateStaffScanDpi({ rastralId: "rastral-3", dpi: 400 });
  assert.ok(Math.abs(r.selected.staffLineThicknessPx - r.selected.pxPerInterline * 0.13) < 0.02);
  assert.ok(Math.abs(r.selected.sixteenthBeamGapPx - r.selected.pxPerInterline * 0.25) < 0.02);
});

test("16. Every rastral #0-#8 strictly decreases in staffHeightMm", () => {
  const heights = Object.values(RASTRAL_CATALOG).map((x) => x.staffHeightMm);
  for (let i = 1; i < heights.length; i++) {
    assert.ok(heights[i] < heights[i - 1], `Expected rastral #${i} < #${i - 1}`);
  }
});

// ============================================================================
// 3. Binary PNG / JPEG Parser & OMR Readiness Flightcheck Tests
// ============================================================================
test("17. Synthetic PNG parser extracts IHDR dimensions, bit depth, color type, and pHYs DPI", () => {
  const png = buildSyntheticPngSpecimen({ widthPx: 3600, heightPx: 4800, dpiX: 400, dpiY: 400, bitDepth: 8, colorType: 0 });
  const parsed = parsePngHeader(png);
  assert.equal(parsed.format, "png");
  assert.equal(parsed.widthPx, 3600);
  assert.equal(parsed.heightPx, 4800);
  assert.equal(parsed.bitDepth, 8);
  assert.equal(parsed.colorType, "grayscale");
  assert.equal(parsed.dpiX, 400);
  assert.equal(parsed.dpiY, 400);
  assert.equal(parsed.dpiSource, "png-pHYs");
});

test("18. PNG without pHYs chunk reports missing dpiSource and infers DPI from sheet size", () => {
  const png = buildSyntheticPngSpecimen({ widthPx: 2700, heightPx: 3600, includePhys: false, bitDepth: 8, colorType: 0 });
  const audit = auditScoreImageReadiness({ bytes: png, rastralId: "rastral-3", paperFormatId: "concert-9x12" });
  assert.equal(audit.metadata.dpiSource, "missing");
  assert.equal(audit.metadata.inferredDpiX, 300);
  assert.equal(audit.metadata.inferredDpiY, 300);
  assert.ok(audit.issues.some((i) => i.code === "MISSING_DPI_METADATA"));
});

test("19. Synthetic JPEG parser extracts SOF0 dimensions, JFIF DPI, and 4:2:0 subsampling", () => {
  const jpg = buildSyntheticJpegSpecimen({ widthPx: 1350, heightPx: 1800, dpiX: 150, dpiY: 150, subsampling: "4:2:0" });
  const parsed = parseJpegHeader(jpg);
  assert.equal(parsed.format, "jpeg");
  assert.equal(parsed.widthPx, 1350);
  assert.equal(parsed.heightPx, 1800);
  assert.equal(parsed.dpiX, 150);
  assert.equal(parsed.dpiY, 150);
  assert.equal(parsed.dpiSource, "jpeg-jfif");
  assert.equal(parsed.chromaSubsampling, "4:2:0");
  assert.equal(parsed.progressive, false);
});

test("20. JPEG SOF2 progressive + 4:4:4 and grayscale sampling parse cleanly", () => {
  const p444 = parseJpegHeader(buildSyntheticJpegSpecimen({ widthPx: 2400, heightPx: 3200, dpiX: 400, dpiY: 400, subsampling: "4:4:4", progressive: true }));
  assert.equal(p444.progressive, true);
  assert.equal(p444.chromaSubsampling, "4:4:4");

  const pGray = parseJpegHeader(buildSyntheticJpegSpecimen({ widthPx: 2400, heightPx: 3200, dpiX: 400, dpiY: 400, subsampling: "grayscale" }));
  assert.equal(pGray.chromaSubsampling, "grayscale");
  assert.equal(pGray.colorType, "grayscale");
});

test("21. JPEG EXIF APP1 little-endian and big-endian DPI tags parse accurately", () => {
  const le = parseJpegHeader(buildExifJpeg({ dpiX: 400, dpiY: 400, littleEndian: true, unit: 2 }));
  assert.equal(le.dpiSource, "jpeg-exif");
  assert.equal(le.dpiX, 400);
  assert.equal(le.dpiY, 400);

  const beCm = parseJpegHeader(buildExifJpeg({ dpiX: 150, dpiY: 150, littleEndian: false, unit: 3 }));
  assert.equal(beCm.dpiSource, "jpeg-exif");
  assert.equal(beCm.dpiX, Math.round(150 * 2.54));
});

test("22. Clean 400 DPI 8-bit Grayscale PNG preset scores 100/100 READY", () => {
  const res = auditScoreImageReadiness({ preset: "clean-400dpi-gray-png" });
  assert.equal(res.readinessScore, 100);
  assert.equal(res.verdict, "READY");
  assert.equal(res.issues.length, 0);
  assert.equal(res.sha256.length, 64);
});

test("23. Phone 150 DPI 4:2:0 JPEG preset flags sub-300 DPI, 4:2:0 mosquito risk, and skew", () => {
  const res = auditScoreImageReadiness({ preset: "phone-150dpi-420-jpeg" });
  assert.equal(res.verdict, "OMR_BLOCKED");
  assert.ok(res.readinessScore < 55);
  const codes = res.issues.map((i) => i.code);
  assert.ok(codes.includes("SUB_300_DPI_RESAMPLE"));
  assert.ok(codes.includes("JPEG_420_CHROMA_MOSQUITO_RISK"));
  assert.ok(codes.includes("SEVERE_STAFF_SKEW"));
});

test("24. Pocket 110 DPI Keystone JPEG preset triggers < 4.5 px collapse and aspect keystone distortion", () => {
  const res = auditScoreImageReadiness({ preset: "keystone-pocket-110dpi-jpeg" });
  assert.equal(res.verdict, "OMR_BLOCKED");
  const codes = res.issues.map((i) => i.code);
  assert.ok(codes.includes("INTERLINE_COLLAPSE_BELOW_4_5PX"));
  assert.ok(codes.includes("ASPECT_KEYSTONE_DISTORTION"));
  assert.ok(codes.includes("JPEG_420_CHROMA_MOSQUITO_RISK"));
});

test("25. Anisotropic X/Y DPI mismatch is detected and penalized", () => {
  const png = buildSyntheticPngSpecimen({ widthPx: 3600, heightPx: 4800, dpiX: 400, dpiY: 300 });
  const res = auditScoreImageReadiness({ bytes: png, rastralId: "rastral-3", paperFormatId: "concert-9x12" });
  assert.ok(res.issues.some((i) => i.code === "ANISOTROPIC_DPI_STRETCH"));
});

test("26. 1-bit bitonal PNG below 400 DPI flags BITONAL_LOW_DPI_BREAKAGE", () => {
  const png = buildSyntheticPngSpecimen({ widthPx: 2700, heightPx: 3600, dpiX: 300, dpiY: 300, bitDepth: 1, colorType: 0 });
  const res = auditScoreImageReadiness({ bytes: png, rastralId: "rastral-3", paperFormatId: "concert-9x12" });
  assert.ok(res.issues.some((i) => i.code === "BITONAL_LOW_DPI_BREAKAGE"));
});

test("27. 24-bit RGB PNG flags informational RGB_STORAGE_OVERHEAD", () => {
  const png = buildSyntheticPngSpecimen({ widthPx: 3600, heightPx: 4800, dpiX: 400, dpiY: 400, bitDepth: 8, colorType: 2 });
  const res = auditScoreImageReadiness({ bytes: png, rastralId: "rastral-3", paperFormatId: "concert-9x12" });
  assert.ok(res.issues.some((i) => i.code === "RGB_STORAGE_OVERHEAD"));
});

test("28. Base64 binary input decodes and matches raw Uint8Array SHA-256", () => {
  const png = buildSyntheticPngSpecimen({ widthPx: 3600, heightPx: 4800, dpiX: 400, dpiY: 400 });
  const b64 = Buffer.from(png).toString("base64");
  const fromBytes = auditScoreImageReadiness({ bytes: png, rastralId: "rastral-3" });
  const fromB64 = auditScoreImageReadiness({ base64: `data:image/png;base64,${b64}`, rastralId: "rastral-3" });
  assert.equal(fromB64.sha256, fromBytes.sha256);
  assert.equal(fromB64.readinessScore, fromBytes.readinessScore);
});

test("29. Structured metadata-only audit works without binary payload", () => {
  const res = auditScoreImageReadiness({
    filename: "meta-only.png",
    widthPx: 3300,
    heightPx: 4677,
    dpiX: 400,
    dpiY: 400,
    format: "png",
    bitDepth: 8,
    colorType: "grayscale",
    rastralId: "rastral-4",
    paperFormatId: "a4"
  });
  assert.equal(res.verdict, "READY");
  assert.equal(res.metadata.dpiSource, "supplied-metadata");
});

test("30. Corrupt/unknown binary signature throws clear validation error", () => {
  assert.throws(
    () => auditScoreImageReadiness({ bytes: new Uint8Array([0x00, 0x01, 0x02, 0x03, 0x04]) }),
    /Unsupported binary image signature/
  );
});

// ============================================================================
// 4. Archive Batch Estimator & Scanner Profile Compiler Tests
// ============================================================================
test("31. Batch estimator compares all 4 archive formats in strict size order", () => {
  const res = estimateArchiveBatchStorage({ pageCount: 100, dpi: 400, paperFormatId: "concert-9x12" });
  assert.equal(res.formatComparison.length, 4);
  const byId = Object.fromEntries(res.formatComparison.map((r) => [r.formatId, r.totalGb]));
  assert.ok(byId["bitonal-1bit-g4-tiff"] < byId["gray-8bit-png"]);
  assert.ok(byId["gray-8bit-png"] < byId["gray-8bit-uncompressed-tiff"]);
  assert.ok(byId["gray-8bit-uncompressed-tiff"] < byId["rgb-24bit-archival-tiff"]);
});

test("32. ADF duplex is substantially faster than manual flatbed", () => {
  const fb = estimateArchiveBatchStorage({ pageCount: 80, dpi: 400, scannerType: "flatbed-manual" });
  const adf = estimateArchiveBatchStorage({ pageCount: 80, dpi: 400, scannerType: "adf-duplex" });
  assert.ok(adf.timeEstimate.totalMinutes < fb.timeEstimate.totalMinutes * 0.25);
});

test("33. 1-bit CCITT Group 4 below 400 DPI emits bitonal warning", () => {
  const w = estimateArchiveBatchStorage({ pageCount: 24, dpi: 300, formatId: "bitonal-1bit-g4-tiff" });
  const ok = estimateArchiveBatchStorage({ pageCount: 24, dpi: 600, formatId: "bitonal-1bit-g4-tiff" });
  assert.ok(w.recommendedBitonalWarning !== null);
  assert.equal(ok.recommendedBitonalWarning, null);
});

test("34. Scanner profile compiler outputs SANE, macOS Image Capture, and VueScan with SHA-256", () => {
  const res = compileScannerProfile({
    rastralId: "rastral-8",
    paperFormatId: "pocket",
    omrEngine: "audiveris",
    targetTool: "vuescan"
  });
  assert.equal(res.metrology.dpi, 600);
  assert.equal(res.primary.id, "vuescan");
  assert.match(res.profiles.sane.content, /--resolution=600/);
  assert.match(res.profiles.sane.content, /--format=png/);
  assert.match(res.profiles["image-capture"].content, /600 dpi/);
  assert.match(res.profiles.vuescan.content, /ScanResolution=600/);
  assert.match(res.profiles.vuescan.content, /JPEGFile=0/);
  assert.equal(res.profiles.sane.sha256, sha256Hex(res.profiles.sane.content));
  assert.equal(res.profiles.vuescan.sha256, sha256Hex(res.profiles.vuescan.content));
});

test("35. Scanner profile compiler sanitizes outputPrefix and switches SANE mode for 1-bit/24-bit", () => {
  const bitonal = compileScannerProfile({ formatId: "bitonal-1bit-g4-tiff", outputPrefix: "my score;rm -rf" });
  assert.match(bitonal.profiles.sane.content, /--mode="Lineart"/);
  assert.match(bitonal.profiles.vuescan.content, /TIFFCompression=G4/);
  assert.doesNotMatch(bitonal.profiles.sane.filename, /[;\s]/);

  const rgb = compileScannerProfile({ formatId: "rgb-24bit-archival-tiff" });
  assert.match(rgb.profiles.sane.content, /--mode="Color"/);
});

// ============================================================================
// 5. Stdio JSON-RPC 2.0 MCP Server Tests (Unit + Live Child Process)
// ============================================================================
test("36. MCP handleJsonRpcMessage supports initialize, ping, notifications, and tools/list", () => {
  assert.equal(MCP_TOOLS.length, 4);
  const init = handleJsonRpcMessage({ jsonrpc: "2.0", id: 1, method: "initialize" });
  assert.equal(init.result.serverInfo.name, "scoredpi-sheet-music-mcp");
  assert.equal(handleJsonRpcMessage({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
  assert.deepEqual(handleJsonRpcMessage({ jsonrpc: "2.0", id: 2, method: "ping" }).result, {});
  const list = handleJsonRpcMessage({ jsonrpc: "2.0", id: 3, method: "tools/list" });
  assert.deepEqual(
    list.result.tools.map((t) => t.name),
    [
      "calculate_staff_scan_dpi",
      "audit_score_image_readiness",
      "estimate_archive_batch_storage",
      "compile_scanner_profile"
    ]
  );
});

test("37. MCP tools/call returns structuredContent for all 4 tools", () => {
  const c1 = handleJsonRpcMessage({
    jsonrpc: "2.0", id: 10, method: "tools/call",
    params: { name: "calculate_staff_scan_dpi", arguments: { rastralId: "rastral-8" } }
  });
  assert.equal(c1.result.isError, false);
  assert.equal(c1.result.structuredContent.thresholds.recommendedDpi, 600);

  const c2 = handleJsonRpcMessage({
    jsonrpc: "2.0", id: 11, method: "tools/call",
    params: { name: "audit_score_image_readiness", arguments: { preset: "clean-400dpi-gray-png" } }
  });
  assert.equal(c2.result.structuredContent.verdict, "READY");

  const c3 = handleJsonRpcMessage({
    jsonrpc: "2.0", id: 12, method: "tools/call",
    params: { name: "estimate_archive_batch_storage", arguments: { pageCount: 64, dpi: 400 } }
  });
  assert.equal(c3.result.structuredContent.inputs.pageCount, 64);

  const c4 = handleJsonRpcMessage({
    jsonrpc: "2.0", id: 13, method: "tools/call",
    params: { name: "compile_scanner_profile", arguments: { targetTool: "sane", rastralId: "rastral-5" } }
  });
  assert.equal(c4.result.structuredContent.metrology.dpi, 400);
});

test("38. MCP error paths handle unknown tool, unknown method, and invalid JSON-RPC", () => {
  const badTool = handleJsonRpcMessage({
    jsonrpc: "2.0", id: 20, method: "tools/call", params: { name: "nonexistent" }
  });
  assert.equal(badTool.result.isError, true);

  const badMethod = handleJsonRpcMessage({ jsonrpc: "2.0", id: 21, method: "unknown/method" });
  assert.equal(badMethod.error.code, -32601);

  const badReq = handleJsonRpcMessage({ id: 22 });
  assert.equal(badReq.error.code, -32600);
});

test("39. Live Stdio JSON-RPC 2.0 MCP Server child process handshake & tool invocation", async () => {
  const child = spawn(process.execPath, [MCP_PATH], { stdio: ["pipe", "pipe", "pipe"] });
  const lines = [];
  let buf = "";
  child.stdout.on("data", (chunk) => {
    buf += chunk.toString("utf8");
    const parts = buf.split("\n");
    buf = parts.pop() || "";
    for (const p of parts) {
      if (p.trim()) lines.push(JSON.parse(p));
    }
  });

  const requests = [
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "calculate_staff_scan_dpi", arguments: { rastralId: "rastral-3", dpi: 300 } } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "audit_score_image_readiness", arguments: { preset: "phone-150dpi-420-jpeg" } } }
  ];
  for (const r of requests) child.stdin.write(JSON.stringify(r) + "\n");
  child.stdin.write("not-json\n");
  child.stdin.end();

  await new Promise((resolve) => child.on("close", resolve));
  assert.equal(lines.length, 5);
  assert.equal(lines[0].result.serverInfo.name, "scoredpi-sheet-music-mcp");
  assert.equal(lines[1].result.tools.length, 4);
  assert.equal(lines[2].result.structuredContent.selected.pxPerInterline, 20.67);
  assert.equal(lines[3].result.structuredContent.verdict, "OMR_BLOCKED");
  assert.equal(lines[4].error.code, -32700);
});

// ============================================================================
// 6. POSIX CLI Live Smoke Tests
// ============================================================================
test("40. CLI --help prints usage cleanly", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, "--help"], { encoding: "utf8" });
  assert.match(out, /ScoreDPI CLI v1\.0\.0/);
  assert.match(out, /scoredpi dpi/);
  assert.match(out, /scoredpi audit/);
});

test("41. CLI dpi --preset pocket-miniature-8 --format json returns exact 600 DPI metrology", () => {
  const raw = execFileSync(process.execPath, [CLI_PATH, "dpi", "--preset", "pocket-miniature-8", "--format", "json"], { encoding: "utf8" });
  const parsed = JSON.parse(raw);
  assert.equal(parsed.rastral.id, "rastral-8");
  assert.equal(parsed.selected.dpi, 600);
  assert.equal(parsed.selected.pxPerInterline, 21.85);
});

test("42. CLI dpi --format text prints human-readable metrology summary", () => {
  const out = execFileSync(process.execPath, [CLI_PATH, "dpi", "--preset", "piano-henle-3", "--format", "text"], { encoding: "utf8" });
  assert.match(out, /20\.67 px\/interline/);
  assert.match(out, /Audiveris 5\.x/);
});

test("43. CLI audit parses real binary PNG file from disk", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "scoredpi-test-"));
  try {
    const f = path.join(tmp, "sample.png");
    fs.writeFileSync(f, buildSyntheticPngSpecimen({ widthPx: 3600, heightPx: 4800, dpiX: 400, dpiY: 400 }));
    const raw = execFileSync(process.execPath, [CLI_PATH, "audit", f, "--rastral", "rastral-3", "--paper", "concert-9x12", "--format", "json"], { encoding: "utf8" });
    const res = JSON.parse(raw);
    assert.equal(res.filename, "sample.png");
    assert.equal(res.verdict, "READY");
    assert.equal(res.metadata.dpiX, 400);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("44. CLI audit --stdin parses binary JPEG piped via stdin", () => {
  const jpg = Buffer.from(buildSyntheticJpegSpecimen({ widthPx: 1350, heightPx: 1800, dpiX: 150, dpiY: 150, subsampling: "4:2:0" }));
  const raw = execFileSync(process.execPath, [CLI_PATH, "audit", "--stdin", "--format", "json"], {
    input: jpg,
    encoding: "utf8"
  });
  const res = JSON.parse(raw);
  assert.equal(res.metadata.format, "jpeg");
  assert.equal(res.metadata.chromaSubsampling, "4:2:0");
  assert.equal(res.verdict, "OMR_BLOCKED");
});

test("45. CLI batch --pages 120 --dpi 400 --format json returns storage & scan time", () => {
  const raw = execFileSync(process.execPath, [CLI_PATH, "batch", "--pages", "120", "--dpi", "400", "--paper", "b4-orchestral", "--format", "json"], { encoding: "utf8" });
  const res = JSON.parse(raw);
  assert.equal(res.inputs.pageCount, 120);
  assert.ok(res.selected.totalGb > 0);
  assert.ok(res.timeEstimate.totalMinutes > 10);
});

test("46. CLI profile --target vuescan --out writes verified VueScan .ini to disk", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "scoredpi-prof-"));
  try {
    const outPath = path.join(tmp, "pocket.ini");
    const raw = execFileSync(process.execPath, [CLI_PATH, "profile", "--preset", "pocket-miniature-8", "--target", "vuescan", "--out", outPath, "--format", "json"], { encoding: "utf8" });
    const res = JSON.parse(raw);
    const written = fs.readFileSync(outPath, "utf8");
    assert.equal(sha256Hex(written), res.primary.sha256);
    assert.match(written, /ScanResolution=600/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("47. Executable permissions (0755) are set on CLI and MCP server", () => {
  assert.equal(fs.statSync(CLI_PATH).mode & 0o111, 0o111);
  assert.equal(fs.statSync(MCP_PATH).mode & 0o111, 0o111);
});

test("48. Core engine has zero node:* imports and MIT package has zero runtime dependencies", () => {
  const src = fs.readFileSync(path.join(ROOT, "src", "core.mjs"), "utf8");
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(/\bfrom\s+["']node:/.test(src), false);
  assert.equal(pkg.license, "MIT");
  assert.equal(pkg.dependencies, undefined);
  assert.equal(Object.keys(RASTRAL_CATALOG).length, 9);
  assert.equal(Object.keys(PAPER_FORMATS).length, 6);
});
