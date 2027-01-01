/**
 * ScoreDPI Core Engine (v1.0.0)
 * Zero-dependency, pure ESM (Node 20+ & modern browsers, zero node:* imports).
 *
 * Capabilities:
 *  1. calculateStaffScanDpi: Rastral #0-#8 & physical score format -> px/interline & scanner DPI metrology
 *  2. auditScoreImageReadiness: Pure-JS binary PNG (IHDR+pHYs) & JPEG (SOF0/SOF2+JFIF/EXIF) OMR flightcheck
 *  3. estimateArchiveBatchStorage: Multi-format archival storage & scan-time estimator
 *  4. compileScannerProfile: SANE scanimage, macOS Image Capture, and VueScan .ini profile compiler
 */

export const ENGINE_VERSION = "1.0.0";

const MM_PER_INCH = 25.4;
const MIB = 1024 * 1024;
const GIB = 1024 * 1024 * 1024;
const HARD_INTERLINE_COLLAPSE_PX = 4.5;

// ============================================================================
// Pure-JS FIPS 180-4 SHA-256 (Bytes & String compatible, zero external deps)
// ============================================================================
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

export function sha256HexBytes(bytes) {
  const src = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  const bitLen = src.length * 8;
  const paddedLen = Math.ceil((src.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(src);
  buf[src.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;
  const w = new Uint32Array(64);

  for (let off = 0; off < paddedLen; off += 64) {
    for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + temp1) >>> 0;
      d = c; c = b; b = a; a = (temp1 + temp2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, "0")).join("");
}

export function sha256Hex(input) {
  if (input instanceof Uint8Array) return sha256HexBytes(input);
  if (input instanceof ArrayBuffer) return sha256HexBytes(new Uint8Array(input));
  return sha256HexBytes(new TextEncoder().encode(String(input ?? "")));
}

function round2(n) {
  return Math.round(n * 100) / 100;
}

function round3(n) {
  return Math.round(n * 1000) / 1000;
}

function clamp(n, lo, hi) {
  return Math.max(lo, Math.min(hi, n));
}

function decodeBase64(b64) {
  const clean = String(b64 || "").replace(/^data:[^;]+;base64,/i, "").replace(/\s+/g, "");
  const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  const lookup = new Uint8Array(256);
  lookup.fill(255);
  for (let i = 0; i < chars.length; i++) lookup[chars.charCodeAt(i)] = i;

  let pad = 0;
  if (clean.endsWith("==")) pad = 2;
  else if (clean.endsWith("=")) pad = 1;

  const outLen = Math.floor((clean.length * 3) / 4) - pad;
  const out = new Uint8Array(Math.max(0, outLen));
  let p = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const a = lookup[clean.charCodeAt(i)] ?? 0;
    const b = lookup[clean.charCodeAt(i + 1)] ?? 0;
    const c = clean[i + 2] === "=" ? 0 : (lookup[clean.charCodeAt(i + 2)] ?? 0);
    const d = clean[i + 3] === "=" ? 0 : (lookup[clean.charCodeAt(i + 3)] ?? 0);
    const triple = (a << 18) | (b << 12) | (c << 6) | d;
    if (p < out.length) out[p++] = (triple >>> 16) & 0xff;
    if (p < out.length) out[p++] = (triple >>> 8) & 0xff;
    if (p < out.length) out[p++] = triple & 0xff;
  }
  return out;
}

// ============================================================================
// Music-Engraving Catalogs: Rastral #0-#8, Paper Formats, OMR Engines
// ============================================================================
export const RASTRAL_CATALOG = {
  "rastral-0": {
    id: "rastral-0",
    rastralNumber: 0,
    shortLabel: "Rastral #0",
    label: "Rastral #0 · 9.2 mm",
    staffHeightMm: 9.2,
    interlineMm: 2.3,
    typicalUse: "Large-print organ, choral sight-reading, beginner piano",
    defaultPaperId: "concert-9x12",
    cueScaleRatio: 0.72
  },
  "rastral-1": {
    id: "rastral-1",
    rastralNumber: 1,
    shortLabel: "Rastral #1",
    label: "Rastral #1 · 8.4 mm",
    staffHeightMm: 8.4,
    interlineMm: 2.1,
    typicalUse: "Large-staff orchestral parts and soloist editions",
    defaultPaperId: "concert-9x12",
    cueScaleRatio: 0.72
  },
  "rastral-2": {
    id: "rastral-2",
    rastralNumber: 2,
    shortLabel: "Rastral #2",
    label: "Rastral #2 · 7.7 mm",
    staffHeightMm: 7.7,
    interlineMm: 1.925,
    typicalUse: "Solo string, wind, and band parts",
    defaultPaperId: "concert-9x12",
    cueScaleRatio: 0.7
  },
  "rastral-3": {
    id: "rastral-3",
    rastralNumber: 3,
    shortLabel: "Rastral #3",
    label: "Rastral #3 · 7.0 mm",
    staffHeightMm: 7.0,
    interlineMm: 1.75,
    typicalUse: "Standard piano/vocal Urtext (Henle, Barenreiter, Peters)",
    defaultPaperId: "concert-9x12",
    cueScaleRatio: 0.7
  },
  "rastral-4": {
    id: "rastral-4",
    rastralNumber: 4,
    shortLabel: "Rastral #4",
    label: "Rastral #4 · 6.3 mm",
    staffHeightMm: 6.3,
    interlineMm: 1.575,
    typicalUse: "Chamber scores, choral octavos, piano accompaniment",
    defaultPaperId: "octavo",
    cueScaleRatio: 0.7
  },
  "rastral-5": {
    id: "rastral-5",
    rastralNumber: 5,
    shortLabel: "Rastral #5",
    label: "Rastral #5 · 5.5 mm",
    staffHeightMm: 5.5,
    interlineMm: 1.375,
    typicalUse: "Orchestral parts, dense choral octavos, conductor scores",
    defaultPaperId: "b4-orchestral",
    cueScaleRatio: 0.68
  },
  "rastral-6": {
    id: "rastral-6",
    rastralNumber: 6,
    shortLabel: "Rastral #6",
    label: "Rastral #6 · 4.8 mm",
    staffHeightMm: 4.8,
    interlineMm: 1.2,
    typicalUse: "Compact full orchestral score, dense vocal-piano reduction",
    defaultPaperId: "a4",
    cueScaleRatio: 0.68
  },
  "rastral-7": {
    id: "rastral-7",
    rastralNumber: 7,
    shortLabel: "Rastral #7",
    label: "Rastral #7 · 4.2 mm",
    staffHeightMm: 4.2,
    interlineMm: 1.05,
    typicalUse: "Study score, hymnals, compact opera piano-vocal scores",
    defaultPaperId: "pocket",
    cueScaleRatio: 0.66
  },
  "rastral-8": {
    id: "rastral-8",
    rastralNumber: 8,
    shortLabel: "Rastral #8",
    label: "Rastral #8 · 3.7 mm",
    staffHeightMm: 3.7,
    interlineMm: 0.925,
    typicalUse: "Pocket / miniature study score (Eulenburg, Dover, Boosey)",
    defaultPaperId: "pocket",
    cueScaleRatio: 0.65
  }
};

export const PAPER_FORMATS = {
  "concert-9x12": {
    id: "concert-9x12",
    label: 'Concert 9×12"',
    shortLabel: '9×12"',
    widthMm: 228.6,
    heightMm: 304.8,
    widthIn: 9.0,
    heightIn: 12.0,
    aspectRatio: round3(228.6 / 304.8),
    notes: "Standard US/European concert sheet music (requires A3/tabloid flatbed or careful stitch)"
  },
  "octavo": {
    id: "octavo",
    label: 'Octavo 6.75×10.5"',
    shortLabel: "Octavo",
    widthMm: 171.45,
    heightMm: 266.7,
    widthIn: 6.75,
    heightIn: 10.5,
    aspectRatio: round3(171.45 / 266.7),
    notes: "Choral octavo folio; fits standard A4/Letter flatbed glass"
  },
  "a4": {
    id: "a4",
    label: "A4 (210×297 mm)",
    shortLabel: "A4",
    widthMm: 210.0,
    heightMm: 297.0,
    widthIn: round3(210.0 / MM_PER_INCH),
    heightIn: round3(297.0 / MM_PER_INCH),
    aspectRatio: round3(210.0 / 297.0),
    notes: "ISO 216 European sheet music and laser-printed parts"
  },
  "us-letter": {
    id: "us-letter",
    label: 'US Letter 8.5×11"',
    shortLabel: "Letter",
    widthMm: 215.9,
    heightMm: 279.4,
    widthIn: 8.5,
    heightIn: 11.0,
    aspectRatio: round3(215.9 / 279.4),
    notes: "Standard North American part/print sheet"
  },
  "b4-orchestral": {
    id: "b4-orchestral",
    label: "B4 Orchestral (250×353 mm)",
    shortLabel: "B4",
    widthMm: 250.0,
    heightMm: 353.0,
    widthIn: round3(250.0 / MM_PER_INCH),
    heightIn: round3(353.0 / MM_PER_INCH),
    aspectRatio: round3(250.0 / 353.0),
    notes: "Large orchestral score & folio parts; requires A3/B4 scanner bed"
  },
  "pocket": {
    id: "pocket",
    label: 'Pocket 5.5×7.75"',
    shortLabel: "Pocket",
    widthMm: 139.7,
    heightMm: 196.85,
    widthIn: 5.5,
    heightIn: 7.75,
    aspectRatio: round3(139.7 / 196.85),
    notes: "Miniature study score; spine gutter shadow requires weighted flat-glass press"
  }
};

export const OMR_ENGINES = {
  "audiveris": {
    id: "audiveris",
    label: "Audiveris 5.x",
    minPxPerInterline: 14.0,
    optimalPxPerInterline: 20.0,
    maxRecommendedPxPerInterline: 34.0,
    preferredMode: "8-bit Grayscale PNG/TIFF (adaptive local binarization)",
    exportFormat: "MusicXML (.mxl)",
    notes: "Uses adaptive local thresholding; ideal interline is 18-22 px with crisp 2-3 px staff lines."
  },
  "photoscore": {
    id: "photoscore",
    label: "PhotoScore Ultimate",
    minPxPerInterline: 13.0,
    optimalPxPerInterline: 18.0,
    maxRecommendedPxPerInterline: 32.0,
    preferredMode: "8-bit Grayscale (256 levels) or clean 400+ DPI 1-bit",
    exportFormat: "Sibelius / MusicXML",
    notes: "Handles 300-400 DPI grayscale well; struggles on JPEG mosquito noise near 16th-note flags."
  },
  "smartscore": {
    id: "smartscore",
    label: "SmartScore 64",
    minPxPerInterline: 12.0,
    optimalPxPerInterline: 17.0,
    maxRecommendedPxPerInterline: 30.0,
    preferredMode: "8-bit Grayscale TIFF (uncompressed or LZW)",
    exportFormat: "ENF / MusicXML",
    notes: "Prefers 300-400 DPI uncompressed grayscale TIFF; avoid aggressive global threshold binarization."
  },
  "musescore": {
    id: "musescore",
    label: "MuseScore PDF Import",
    minPxPerInterline: 14.0,
    optimalPxPerInterline: 19.0,
    maxRecommendedPxPerInterline: 32.0,
    preferredMode: "8-bit Grayscale PNG/PDF (zero JPEG 4:2:0 re-encoding)",
    exportFormat: "MSCZ / MusicXML",
    notes: "Backed by Audiveris OMR pipeline; raster PDFs below 300 DPI drop accidentals and ledger lines."
  }
};

export const ARCHIVE_FORMATS = {
  "gray-8bit-png": {
    id: "gray-8bit-png",
    label: "8-bit Grayscale PNG",
    shortLabel: "8-bit Gray PNG",
    bitsPerPixel: 8,
    compressionRatio: 2.55,
    omrSafe: true,
    extension: ".png",
    notes: "Lossless archival & OMR sweet spot; preserves anti-aliased staff hairlines for Sauvola binarization."
  },
  "bitonal-1bit-g4-tiff": {
    id: "bitonal-1bit-g4-tiff",
    label: "1-bit CCITT Group 4 TIFF",
    shortLabel: "1-bit G4 TIFF",
    bitsPerPixel: 1,
    compressionRatio: 16.5,
    omrSafe: true,
    extension: ".tif",
    notes: "Ultra-compact black-and-white archival master; use >= 400 DPI so thin staff lines do not break."
  },
  "gray-8bit-uncompressed-tiff": {
    id: "gray-8bit-uncompressed-tiff",
    label: "8-bit Uncompressed TIFF",
    shortLabel: "8-bit Raw TIFF",
    bitsPerPixel: 8,
    compressionRatio: 1.0,
    omrSafe: true,
    extension: ".tif",
    notes: "Zero-compression master preferred by preservation libraries and SmartScore 64."
  },
  "rgb-24bit-archival-tiff": {
    id: "rgb-24bit-archival-tiff",
    label: "24-bit RGB Archival TIFF",
    shortLabel: "24-bit RGB TIFF",
    bitsPerPixel: 24,
    compressionRatio: 1.0,
    omrSafe: true,
    extension: ".tif",
    notes: "Full-color preservation master for manuscript markings, red/blue conductor annotations, and yellowed vellum."
  }
};

export const SCANNER_SPEED_PROFILES = {
  "flatbed-manual": {
    id: "flatbed-manual",
    label: "Flatbed (Manual Page Turn)",
    baseSecondsPerPageAt300: 16.0,
    dpiTimeExponent: 0.72,
    handlingSeconds: 7.5
  },
  "overhead-book": {
    id: "overhead-book",
    label: "Overhead Book Scanner (CZUR / V-Cradle)",
    baseSecondsPerPageAt300: 4.5,
    dpiTimeExponent: 0.45,
    handlingSeconds: 3.0
  },
  "adf-simplex": {
    id: "adf-simplex",
    label: "Sheet-Fed ADF (Simplex, Unbound Parts)",
    baseSecondsPerPageAt300: 3.2,
    dpiTimeExponent: 0.85,
    handlingSeconds: 0.8
  },
  "adf-duplex": {
    id: "adf-duplex",
    label: "Sheet-Fed ADF (Duplex, Unbound Parts)",
    baseSecondsPerPageAt300: 1.8,
    dpiTimeExponent: 0.85,
    handlingSeconds: 0.4
  }
};

export const STUDIO_PRESETS = {
  "piano-henle-3": {
    id: "piano-henle-3",
    label: "Piano Urtext #3",
    subtitle: "Henle 7.0 mm · Concert 9×12\"",
    rastralId: "rastral-3",
    paperFormatId: "concert-9x12",
    omrEngine: "audiveris",
    previewDpi: 300,
    hasCueNotes: false,
    denseBeams: false,
    pages: 24
  },
  "orchestral-part-5": {
    id: "orchestral-part-5",
    label: "Orchestral #5",
    subtitle: "5.5 mm · B4 Part · Cue Notes",
    rastralId: "rastral-5",
    paperFormatId: "b4-orchestral",
    omrEngine: "photoscore",
    previewDpi: 400,
    hasCueNotes: true,
    denseBeams: true,
    pages: 48
  },
  "pocket-miniature-8": {
    id: "pocket-miniature-8",
    label: "Pocket Score #8",
    subtitle: "3.7 mm Miniature · 600 DPI",
    rastralId: "rastral-8",
    paperFormatId: "pocket",
    omrEngine: "audiveris",
    previewDpi: 600,
    hasCueNotes: true,
    denseBeams: false,
    pages: 120
  }
};

const STANDARD_DPI_DETENTS = [300, 400, 600, 1200];

function snapToOpticalDpi(rawDpi) {
  for (const d of STANDARD_DPI_DETENTS) {
    if (d >= rawDpi) return d;
  }
  return 1200;
}

// ============================================================================
// 1. Rastral Staff-Height -> Scanner DPI & px/interline Calibrator
// ============================================================================
export function calculateStaffScanDpi(options = {}) {
  const rastralId = options.rastralId && RASTRAL_CATALOG[options.rastralId] ? options.rastralId : "rastral-3";
  const baseRastral = RASTRAL_CATALOG[rastralId];
  const staffHeightMm = Number.isFinite(Number(options.customStaffHeightMm)) && Number(options.customStaffHeightMm) >= 2.0 && Number(options.customStaffHeightMm) <= 16.0
    ? Number(options.customStaffHeightMm)
    : baseRastral.staffHeightMm;
  const interlineMm = round3(staffHeightMm / 4);

  const paperFormatId = options.paperFormatId && PAPER_FORMATS[options.paperFormatId]
    ? options.paperFormatId
    : baseRastral.defaultPaperId;
  const paper = PAPER_FORMATS[paperFormatId];

  const omrEngineId = options.omrEngine && OMR_ENGINES[options.omrEngine]
    ? options.omrEngine
    : "audiveris";
  const engine = OMR_ENGINES[omrEngineId];

  const hasCueNotes = Boolean(options.hasCueNotes);
  const denseBeams = Boolean(options.denseBeams);
  const bitonalTarget = Boolean(options.bitonalTarget);

  const cueScale = hasCueNotes ? baseRastral.cueScaleRatio : 1.0;
  const densityBoost = denseBeams ? 1.12 : 1.0;
  const bitonalBoost = bitonalTarget ? 1.25 : 1.0;

  const effectiveTargetInterlinePx = engine.optimalPxPerInterline * densityBoost * bitonalBoost;
  const effectiveMinInterlinePx = engine.minPxPerInterline * (denseBeams ? 1.06 : 1.0);

  // Raw continuous DPI needed so both main staff (and cue notes if present) clear thresholds
  const rawMinDpiMain = (effectiveMinInterlinePx * MM_PER_INCH) / interlineMm;
  const rawMinDpiCue = hasCueNotes
    ? (Math.max(HARD_INTERLINE_COLLAPSE_PX * 1.9, 10.0) * MM_PER_INCH) / (interlineMm * cueScale)
    : 0;
  const rawMinimumDpi = Math.max(rawMinDpiMain, rawMinDpiCue);

  const rawOptimalDpiMain = (effectiveTargetInterlinePx * MM_PER_INCH) / interlineMm;
  const rawOptimalDpiCue = hasCueNotes
    ? (14.0 * MM_PER_INCH) / (interlineMm * cueScale)
    : 0;
  const rawOptimalDpi = Math.max(rawOptimalDpiMain, rawOptimalDpiCue);

  const minimumDpi = snapToOpticalDpi(rawMinimumDpi);
  const recommendedDpi = snapToOpticalDpi(rawOptimalDpi);
  const archivalDpi = recommendedDpi < 600 ? 600 : 1200;

  // Evaluate a specific preview/selected DPI (defaults to recommendedDpi)
  const testDpi = Number.isFinite(Number(options.dpi)) && Number(options.dpi) >= 50 && Number(options.dpi) <= 2400
    ? Math.round(Number(options.dpi))
    : recommendedDpi;

  const evaluateAtDpi = (dpi) => {
    const pxPerMm = dpi / MM_PER_INCH;
    const staffHeightPx = round2(staffHeightMm * pxPerMm);
    const pxPerInterline = round2(interlineMm * pxPerMm);
    const cuePxPerInterline = round2(interlineMm * cueScale * pxPerMm);
    // Standard engraving proportions (Gould): staff line = 0.13 space, 16th-note beam gap = 0.25 space
    const staffLineThicknessPx = round2(pxPerInterline * 0.13);
    const sixteenthBeamGapPx = round2(pxPerInterline * 0.25);
    const ledgerLineThicknessPx = round2(pxPerInterline * 0.16);
    const pageWidthPx = Math.round(paper.widthMm * pxPerMm);
    const pageHeightPx = Math.round(paper.heightMm * pxPerMm);
    const megapixels = round2((pageWidthPx * pageHeightPx) / 1_000_000);

    let status = "OPTIMAL";
    let beamSeparationRisk = "LOW";
    let summary = `Clean ${pxPerInterline} px/interline separation for beams, flags, and ledger lines.`;

    if (pxPerInterline < HARD_INTERLINE_COLLAPSE_PX || (hasCueNotes && cuePxPerInterline < HARD_INTERLINE_COLLAPSE_PX)) {
      status = "FAIL";
      beamSeparationRisk = "CRITICAL";
      summary = `Below ${HARD_INTERLINE_COLLAPSE_PX} px/interline hard collapse floor: 16th-note beams and ledger lines fuse.`;
    } else if (pxPerInterline < engine.minPxPerInterline || staffLineThicknessPx < 1.35) {
      status = "MARGINAL";
      beamSeparationRisk = "HIGH";
      summary = `Sub-threshold for ${engine.label} (${pxPerInterline} px/space < ${engine.minPxPerInterline} px min); thin staff lines and flags risk dropouts.`;
    } else if (pxPerInterline < engine.optimalPxPerInterline) {
      status = "PASS";
      beamSeparationRisk = "LOW";
      summary = `Meets ${engine.label} minimum; stepping up to ${recommendedDpi} DPI sharpens dense beams and accidentals.`;
    }

    const engineMatrix = Object.values(OMR_ENGINES).map((eng) => {
      let verdict = "OPTIMAL";
      if (pxPerInterline < HARD_INTERLINE_COLLAPSE_PX) verdict = "FAIL";
      else if (pxPerInterline < eng.minPxPerInterline) verdict = "MARGINAL";
      else if (pxPerInterline < eng.optimalPxPerInterline) verdict = "PASS";
      return {
        engineId: eng.id,
        label: eng.label,
        minPxPerInterline: eng.minPxPerInterline,
        optimalPxPerInterline: eng.optimalPxPerInterline,
        verdict,
        deltaFromOptimalPx: round2(pxPerInterline - eng.optimalPxPerInterline)
      };
    });

    return {
      dpi,
      pxPerMm: round3(pxPerMm),
      staffHeightPx,
      pxPerInterline,
      cuePxPerInterline,
      staffLineThicknessPx,
      sixteenthBeamGapPx,
      ledgerLineThicknessPx,
      pageWidthPx,
      pageHeightPx,
      megapixels,
      status,
      beamSeparationRisk,
      summary,
      engineMatrix
    };
  };

  const selected = evaluateAtDpi(testDpi);
  const dpiLadder = [150, 300, 400, 600, 1200].map((d) => evaluateAtDpi(d));

  const flatbedWarning = paper.widthMm > 216 || paper.heightMm > 297
    ? `${paper.label} exceeds standard A4/Letter flatbed glass (216×297 mm); use an A3/tabloid flatbed, overhead V-cradle scanner, or 2-pass stitch.`
    : `${paper.label} fits standard A4/Letter flatbed glass without cropping.`;

  return {
    version: ENGINE_VERSION,
    rastral: {
      ...baseRastral,
      staffHeightMm: round2(staffHeightMm),
      interlineMm
    },
    paperFormat: paper,
    omrEngine: engine,
    flags: {
      hasCueNotes,
      denseBeams,
      bitonalTarget,
      hardCollapseFloorPx: HARD_INTERLINE_COLLAPSE_PX
    },
    thresholds: {
      rawMinimumDpi: round2(rawMinimumDpi),
      rawOptimalDpi: round2(rawOptimalDpi),
      minimumDpi,
      recommendedDpi,
      archivalDpi
    },
    selected,
    dpiLadder,
    flatbedWarning
  };
}

// ============================================================================
// 2. Pure-JS Binary PNG & JPEG Header Parsers + Built-In Binary Specimens
// ============================================================================
const CRC32_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC32_TABLE[n] = c >>> 0;
}

function crc32Bytes(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC32_TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function makePngChunk(type, data) {
  const out = new Uint8Array(12 + data.length);
  const v = new DataView(out.buffer);
  v.setUint32(0, data.length, false);
  for (let i = 0; i < 4; i++) out[4 + i] = type.charCodeAt(i);
  out.set(data, 8);
  const crc = crc32Bytes(out.subarray(4, 8 + data.length));
  v.setUint32(8 + data.length, crc, false);
  return out;
}

export function buildSyntheticPngSpecimen({ widthPx = 3600, heightPx = 4800, dpiX = 400, dpiY = 400, bitDepth = 8, colorType = 0, includePhys = true } = {}) {
  const sig = new Uint8Array([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = new Uint8Array(13);
  const iv = new DataView(ihdr.buffer);
  iv.setUint32(0, widthPx, false);
  iv.setUint32(4, heightPx, false);
  ihdr[8] = bitDepth;
  ihdr[9] = colorType;
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const chunks = [sig, makePngChunk("IHDR", ihdr)];
  if (includePhys && dpiX > 0 && dpiY > 0) {
    const phys = new Uint8Array(9);
    const pv = new DataView(phys.buffer);
    pv.setUint32(0, Math.round(dpiX / 0.0254), false);
    pv.setUint32(4, Math.round(dpiY / 0.0254), false);
    phys[8] = 1; // meter
    chunks.push(makePngChunk("pHYs", phys));
  }
  // Minimal valid zlib header + empty block payload in IDAT + IEND for header-level inspection
  chunks.push(makePngChunk("IDAT", new Uint8Array([0x78, 0x9c, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01])));
  chunks.push(makePngChunk("IEND", new Uint8Array(0)));

  const total = chunks.reduce((s, c) => s + c.length, 0);
  const merged = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    merged.set(c, off);
    off += c.length;
  }
  return merged;
}

export function buildSyntheticJpegSpecimen({ widthPx = 1275, heightPx = 1650, dpiX = 150, dpiY = 150, subsampling = "4:2:0", progressive = false } = {}) {
  const parts = [];
  // SOI
  parts.push(new Uint8Array([0xff, 0xd8]));

  // JFIF APP0 (16 bytes payload + 2 length = 18)
  const jfif = new Uint8Array([
    0xff, 0xe0, 0x00, 0x10,
    0x4a, 0x46, 0x49, 0x46, 0x00, // "JFIF\0"
    0x01, 0x01, // v1.1
    0x01, // units = DPI
    (dpiX >>> 8) & 0xff, dpiX & 0xff,
    (dpiY >>> 8) & 0xff, dpiY & 0xff,
    0x00, 0x00
  ]);
  parts.push(jfif);

  // SOF0 (0xC0) or SOF2 (0xC2)
  const isGray = subsampling === "grayscale";
  const numComp = isGray ? 1 : 3;
  const sofLen = 8 + numComp * 3;
  const sof = new Uint8Array(2 + sofLen);
  sof[0] = 0xff;
  sof[1] = progressive ? 0xc2 : 0xc0;
  sof[2] = (sofLen >>> 8) & 0xff;
  sof[3] = sofLen & 0xff;
  sof[4] = 8; // precision 8-bit
  sof[5] = (heightPx >>> 8) & 0xff;
  sof[6] = heightPx & 0xff;
  sof[7] = (widthPx >>> 8) & 0xff;
  sof[8] = widthPx & 0xff;
  sof[9] = numComp;
  if (isGray) {
    sof[10] = 1; sof[11] = 0x11; sof[12] = 0;
  } else {
    const yFactor = subsampling === "4:2:0" ? 0x22 : subsampling === "4:2:2" ? 0x21 : 0x11;
    sof[10] = 1; sof[11] = yFactor; sof[12] = 0;
    sof[13] = 2; sof[14] = 0x11; sof[15] = 1;
    sof[16] = 3; sof[17] = 0x11; sof[18] = 1;
  }
  parts.push(sof);

  // EOI
  parts.push(new Uint8Array([0xff, 0xd9]));

  const total = parts.reduce((s, p) => s + p.length, 0);
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export const FLIGHTCHECK_SPECIMENS = {
  "clean-400dpi-gray-png": {
    id: "clean-400dpi-gray-png",
    label: "Clean 400 DPI 8-bit Grayscale PNG",
    filename: "chopin-ballade-p01-400dpi.png",
    rastralId: "rastral-3",
    paperFormatId: "concert-9x12",
    skewDeg: 0.15,
    buildBytes: () => buildSyntheticPngSpecimen({ widthPx: 3600, heightPx: 4800, dpiX: 400, dpiY: 400, bitDepth: 8, colorType: 0 })
  },
  "phone-150dpi-420-jpeg": {
    id: "phone-150dpi-420-jpeg",
    label: "Phone 150 DPI 4:2:0 JPEG Snapshot",
    filename: "stand-photo-150dpi-420.jpg",
    rastralId: "rastral-5",
    paperFormatId: "concert-9x12",
    skewDeg: 2.4,
    buildBytes: () => buildSyntheticJpegSpecimen({ widthPx: 1350, heightPx: 1800, dpiX: 150, dpiY: 150, subsampling: "4:2:0" })
  },
  "keystone-pocket-110dpi-jpeg": {
    id: "keystone-pocket-110dpi-jpeg",
    label: "Keystone Pocket Score 110 DPI JPEG",
    filename: "pocket-symphony-p14-110dpi.jpg",
    rastralId: "rastral-8",
    paperFormatId: "pocket",
    skewDeg: 3.1,
    buildBytes: () => buildSyntheticJpegSpecimen({ widthPx: 605, heightPx: 1040, dpiX: 110, dpiY: 110, subsampling: "4:2:0", progressive: true })
  }
};

const PNG_COLOR_TYPES = {
  0: "grayscale",
  2: "rgb",
  3: "indexed",
  4: "grayscale-alpha",
  6: "rgba"
};

export function parsePngHeader(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 24) return null;
  if (
    u8[0] !== 137 || u8[1] !== 80 || u8[2] !== 78 || u8[3] !== 71 ||
    u8[4] !== 13 || u8[5] !== 10 || u8[6] !== 26 || u8[7] !== 10
  ) {
    return null;
  }

  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  let off = 8;
  let widthPx = 0;
  let heightPx = 0;
  let bitDepth = 8;
  let colorTypeCode = 0;
  let dpiX = null;
  let dpiY = null;
  let physUnit = null;
  let hasPhys = false;

  while (off + 12 <= u8.length) {
    const chunkLen = view.getUint32(off, false);
    const type = String.fromCharCode(u8[off + 4], u8[off + 5], u8[off + 6], u8[off + 7]);
    const dataOff = off + 8;
    if (dataOff + chunkLen + 4 > u8.length) break;

    if (type === "IHDR" && chunkLen >= 13) {
      widthPx = view.getUint32(dataOff, false);
      heightPx = view.getUint32(dataOff + 4, false);
      bitDepth = u8[dataOff + 8];
      colorTypeCode = u8[dataOff + 9];
    } else if (type === "pHYs" && chunkLen >= 9) {
      hasPhys = true;
      const ppuX = view.getUint32(dataOff, false);
      const ppuY = view.getUint32(dataOff + 4, false);
      physUnit = u8[dataOff + 8];
      if (physUnit === 1 && ppuX > 0 && ppuY > 0) {
        dpiX = Math.round(ppuX * 0.0254);
        dpiY = Math.round(ppuY * 0.0254);
      }
    } else if (type === "IEND") {
      break;
    }

    off = dataOff + chunkLen + 4;
  }

  return {
    format: "png",
    widthPx,
    heightPx,
    bitDepth,
    colorType: PNG_COLOR_TYPES[colorTypeCode] || `unknown(${colorTypeCode})`,
    dpiX,
    dpiY,
    dpiSource: hasPhys && physUnit === 1 ? "png-pHYs" : "missing",
    chromaSubsampling: "none-lossless",
    progressive: false,
    byteLength: u8.length
  };
}

function parseExifResolution(u8, startOff, segEnd) {
  // Expect "Exif\0\0"
  if (startOff + 14 > segEnd) return null;
  if (
    u8[startOff] !== 0x45 || u8[startOff + 1] !== 0x78 ||
    u8[startOff + 2] !== 0x69 || u8[startOff + 3] !== 0x66 ||
    u8[startOff + 4] !== 0x00 || u8[startOff + 5] !== 0x00
  ) {
    return null;
  }
  const tiffBase = startOff + 6;
  const little = u8[tiffBase] === 0x49 && u8[tiffBase + 1] === 0x49;
  const big = u8[tiffBase] === 0x4d && u8[tiffBase + 1] === 0x4d;
  if (!little && !big) return null;

  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  const magic = view.getUint16(tiffBase + 2, little);
  if (magic !== 42) return null;

  const ifd0Off = tiffBase + view.getUint32(tiffBase + 4, little);
  if (ifd0Off + 2 > segEnd) return null;
  const count = view.getUint16(ifd0Off, little);

  let xRes = null;
  let yRes = null;
  let unit = 2; // default inches

  for (let i = 0; i < count; i++) {
    const entry = ifd0Off + 2 + i * 12;
    if (entry + 12 > segEnd) break;
    const tag = view.getUint16(entry, little);
    const type = view.getUint16(entry + 2, little);
    const valOff = view.getUint32(entry + 8, little);

    if ((tag === 0x011a || tag === 0x011b) && type === 5) {
      const ratPos = tiffBase + valOff;
      if (ratPos + 8 <= segEnd) {
        const num = view.getUint32(ratPos, little);
        const den = view.getUint32(ratPos + 4, little);
        if (den > 0) {
          if (tag === 0x011a) xRes = num / den;
          else yRes = num / den;
        }
      }
    } else if (tag === 0x0128) {
      unit = view.getUint16(entry + 8, little);
    }
  }

  if (xRes === null && yRes === null) return null;
  const factor = unit === 3 ? 2.54 : 1.0; // 3 = cm -> convert to DPI
  return {
    dpiX: xRes !== null ? Math.round(xRes * factor) : null,
    dpiY: yRes !== null ? Math.round(yRes * factor) : null
  };
}

export function parseJpegHeader(bytes) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 4 || u8[0] !== 0xff || u8[1] !== 0xd8) return null;

  const view = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
  let off = 2;
  let widthPx = 0;
  let heightPx = 0;
  let bitDepth = 8;
  let numComponents = 3;
  let chromaSubsampling = "unknown";
  let progressive = false;
  let dpiX = null;
  let dpiY = null;
  let dpiSource = "missing";

  while (off + 4 <= u8.length) {
    if (u8[off] !== 0xff) {
      off++;
      continue;
    }
    while (off < u8.length && u8[off] === 0xff) off++;
    if (off >= u8.length) break;
    const marker = u8[off++];
    if (marker === 0xd9 || marker === 0xda) break; // EOI or SOS
    if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd7)) continue;

    if (off + 2 > u8.length) break;
    const segLen = view.getUint16(off, false);
    const dataOff = off + 2;
    const segEnd = off + segLen;
    if (segLen < 2 || segEnd > u8.length) break;

    if (marker === 0xe0 && segLen >= 16) {
      // JFIF APP0
      if (
        u8[dataOff] === 0x4a && u8[dataOff + 1] === 0x46 &&
        u8[dataOff + 2] === 0x49 && u8[dataOff + 3] === 0x46 && u8[dataOff + 4] === 0x00
      ) {
        const units = u8[dataOff + 7];
        const xd = view.getUint16(dataOff + 8, false);
        const yd = view.getUint16(dataOff + 10, false);
        if (units === 1 && xd > 0 && yd > 0) {
          dpiX = xd;
          dpiY = yd;
          dpiSource = "jpeg-jfif";
        } else if (units === 2 && xd > 0 && yd > 0) {
          dpiX = Math.round(xd * 2.54);
          dpiY = Math.round(yd * 2.54);
          dpiSource = "jpeg-jfif-dpcm";
        }
      }
    } else if (marker === 0xe1 && dpiX === null) {
      // EXIF APP1
      const exifDpi = parseExifResolution(u8, dataOff, segEnd);
      if (exifDpi && exifDpi.dpiX && exifDpi.dpiY) {
        dpiX = exifDpi.dpiX;
        dpiY = exifDpi.dpiY;
        dpiSource = "jpeg-exif";
      }
    } else if (marker === 0xc0 || marker === 0xc2) {
      progressive = marker === 0xc2;
      if (dataOff + 6 <= segEnd) {
        bitDepth = u8[dataOff];
        heightPx = view.getUint16(dataOff + 1, false);
        widthPx = view.getUint16(dataOff + 3, false);
        numComponents = u8[dataOff + 5];
        if (numComponents === 1) {
          chromaSubsampling = "grayscale";
        } else if (numComponents >= 3 && dataOff + 15 <= segEnd) {
          const ySampling = u8[dataOff + 7];
          const yH = (ySampling >>> 4) & 0x0f;
          const yV = ySampling & 0x0f;
          const cbSampling = u8[dataOff + 10];
          const cbH = (cbSampling >>> 4) & 0x0f;
          const cbV = cbSampling & 0x0f;
          if (yH === 2 && yV === 2 && cbH === 1 && cbV === 1) chromaSubsampling = "4:2:0";
          else if (yH === 2 && yV === 1 && cbH === 1 && cbV === 1) chromaSubsampling = "4:2:2";
          else if (yH === 1 && yV === 2 && cbH === 1 && cbV === 1) chromaSubsampling = "4:4:0";
          else if (yH === 1 && yV === 1 && cbH === 1 && cbV === 1) chromaSubsampling = "4:4:4";
          else chromaSubsampling = `${yH}x${yV}:${cbH}x${cbV}`;
        }
      }
    }

    off = segEnd;
  }

  return {
    format: "jpeg",
    widthPx,
    heightPx,
    bitDepth,
    colorType: numComponents === 1 ? "grayscale" : "ycbcr-rgb",
    dpiX,
    dpiY,
    dpiSource,
    chromaSubsampling,
    progressive,
    byteLength: u8.length
  };
}

export function auditScoreImageReadiness(input = {}) {
  let rawBytes = null;
  let filename = input.filename || "score-page";
  let rastralId = input.rastralId && RASTRAL_CATALOG[input.rastralId] ? input.rastralId : "rastral-3";
  let paperFormatId = input.paperFormatId && PAPER_FORMATS[input.paperFormatId] ? input.paperFormatId : "concert-9x12";
  let omrEngineId = input.omrEngine && OMR_ENGINES[input.omrEngine] ? input.omrEngine : "audiveris";
  let skewDeg = Number.isFinite(Number(input.skewDeg)) ? Math.abs(Number(input.skewDeg)) : 0;

  if (input.preset && FLIGHTCHECK_SPECIMENS[input.preset]) {
    const spec = FLIGHTCHECK_SPECIMENS[input.preset];
    rawBytes = spec.buildBytes();
    filename = input.filename || spec.filename;
    rastralId = input.rastralId || spec.rastralId;
    paperFormatId = input.paperFormatId || spec.paperFormatId;
    if (input.skewDeg === undefined) skewDeg = spec.skewDeg;
  } else if (input.bytes instanceof Uint8Array) {
    rawBytes = input.bytes;
  } else if (input.bytes instanceof ArrayBuffer) {
    rawBytes = new Uint8Array(input.bytes);
  } else if (typeof input.base64 === "string" && input.base64.trim().length > 0) {
    rawBytes = decodeBase64(input.base64);
  }

  let parsed = null;
  if (rawBytes && rawBytes.length >= 4) {
    parsed = parsePngHeader(rawBytes) || parseJpegHeader(rawBytes);
    if (!parsed) {
      throw new Error("Unsupported binary image signature. Provide a valid PNG or JPEG file (or metadata dimensions).");
    }
  } else if (Number.isFinite(Number(input.widthPx)) && Number.isFinite(Number(input.heightPx))) {
    const fmt = String(input.format || "png").toLowerCase();
    parsed = {
      format: fmt,
      widthPx: Math.round(Number(input.widthPx)),
      heightPx: Math.round(Number(input.heightPx)),
      bitDepth: Number.isFinite(Number(input.bitDepth)) ? Number(input.bitDepth) : 8,
      colorType: String(input.colorType || (fmt === "jpeg" || fmt === "jpg" ? "ycbcr-rgb" : "grayscale")).toLowerCase(),
      dpiX: Number.isFinite(Number(input.dpiX)) && Number(input.dpiX) > 0 ? Math.round(Number(input.dpiX)) : null,
      dpiY: Number.isFinite(Number(input.dpiY)) && Number(input.dpiY) > 0 ? Math.round(Number(input.dpiY)) : null,
      dpiSource: Number.isFinite(Number(input.dpiX)) ? "supplied-metadata" : "missing",
      chromaSubsampling: String(input.chromaSubsampling || (fmt === "jpeg" || fmt === "jpg" ? "4:2:0" : "none-lossless")),
      progressive: Boolean(input.progressive),
      byteLength: Number.isFinite(Number(input.byteLength)) ? Number(input.byteLength) : 0
    };
  } else {
    throw new Error("Provide binary PNG/JPEG 'bytes', 'base64', 'preset', or explicit 'widthPx' and 'heightPx' metadata.");
  }

  const paper = PAPER_FORMATS[paperFormatId];
  const rastral = RASTRAL_CATALOG[rastralId];
  const engine = OMR_ENGINES[omrEngineId];

  // Infer effective DPI from physical sheet dimensions if header DPI is absent or sanity-check mismatch
  const inferredDpiX = Math.round(parsed.widthPx / paper.widthIn);
  const inferredDpiY = Math.round(parsed.heightPx / paper.heightIn);
  const effectiveDpiX = parsed.dpiX || inferredDpiX;
  const effectiveDpiY = parsed.dpiY || inferredDpiY;
  const effectiveDpi = Math.min(effectiveDpiX, effectiveDpiY);

  const dpiCalc = calculateStaffScanDpi({
    rastralId,
    paperFormatId,
    omrEngine: omrEngineId,
    dpi: effectiveDpi
  });

  const issues = [];
  const remediationSteps = [];
  let score = 100;

  // 1. Metadata DPI presence
  if (parsed.dpiSource === "missing") {
    score -= 6;
    issues.push({
      severity: "medium",
      code: "MISSING_DPI_METADATA",
      message: `No embedded pHYs/JFIF/EXIF DPI tag found; inferred ~${inferredDpiX}×${inferredDpiY} DPI from ${paper.label}.`,
      fix: "Embed physical pHYs/TIFF resolution tags when saving so OMR engines infer true staff scale automatically."
    });
    remediationSteps.push(`Write explicit ${dpiCalc.thresholds.recommendedDpi} DPI physical resolution metadata into the master PNG/TIFF.`);
  }

  // 2. Anisotropic X/Y DPI mismatch
  const dpiDeltaRatio = Math.abs(effectiveDpiX - effectiveDpiY) / Math.max(1, effectiveDpiX, effectiveDpiY);
  if (dpiDeltaRatio > 0.025) {
    score -= 14;
    issues.push({
      severity: "high",
      code: "ANISOTROPIC_DPI_STRETCH",
      message: `Non-square pixel density detected (${effectiveDpiX}×${effectiveDpiY} DPI, ${round2(dpiDeltaRatio * 100)}% stretch).`,
      fix: "Resample horizontally/vertically to equal X/Y DPI before OMR; stretched noteheads break oval template matching."
    });
    remediationSteps.push("Normalize X and Y DPI to identical square pixels before OMR import.");
  }

  // 3. px/interline & sub-300 DPI phone resample check
  const pxInterline = dpiCalc.selected.pxPerInterline;
  if (pxInterline < HARD_INTERLINE_COLLAPSE_PX) {
    score -= 52;
    issues.push({
      severity: "critical",
      code: "INTERLINE_COLLAPSE_BELOW_4_5PX",
      message: `Estimated ${pxInterline} px/interline (< ${HARD_INTERLINE_COLLAPSE_PX} px hard floor) for ${rastral.label} at ${effectiveDpi} DPI: sixteenth-note beams and ledger lines collapse.`,
      fix: `Rescan directly at ${dpiCalc.thresholds.recommendedDpi} DPI optical (do not AI-upscale a low-res photo).`
    });
    remediationSteps.push(`Rescan the original print at ${dpiCalc.thresholds.recommendedDpi} DPI grayscale (target >= ${engine.optimalPxPerInterline} px/interline).`);
  } else if (effectiveDpi < 300) {
    score -= 32;
    issues.push({
      severity: "high",
      code: "SUB_300_DPI_RESAMPLE",
      message: `Effective scan density is ${effectiveDpi} DPI (< 300 DPI minimum; ${pxInterline} px/interline on ${rastral.shortLabel}).`,
      fix: `Rescan at ${dpiCalc.thresholds.recommendedDpi} DPI optical to keep thin staff lines above 1.8 px.`
    });
    remediationSteps.push(`Increase scanner optical resolution from ${effectiveDpi} DPI to ${dpiCalc.thresholds.recommendedDpi} DPI.`);
  } else if (pxInterline < engine.minPxPerInterline) {
    score -= 20;
    issues.push({
      severity: "high",
      code: "BELOW_ENGINE_INTERLINE_MIN",
      message: `${pxInterline} px/interline is below ${engine.label} minimum (${engine.minPxPerInterline} px) for ${rastral.label}.`,
      fix: `Step up from ${effectiveDpi} DPI to ${dpiCalc.thresholds.recommendedDpi} DPI for dense engraving and cue notes.`
    });
    remediationSteps.push(`Raise scan resolution to ${dpiCalc.thresholds.recommendedDpi} DPI for ${rastral.shortLabel}.`);
  } else if (pxInterline < engine.optimalPxPerInterline) {
    score -= 7;
    issues.push({
      severity: "info",
      code: "BELOW_ENGINE_OPTIMAL_INTERLINE",
      message: `${pxInterline} px/interline clears minimum, below ${engine.label} optimal ${engine.optimalPxPerInterline} px.`,
      fix: `Optional: rescan at ${dpiCalc.thresholds.recommendedDpi} DPI if score contains dense 32nd beams or cue staves.`
    });
  }

  // 4. JPEG 4:2:0 chroma subsampling mosquito-noise check
  const isJpeg = parsed.format === "jpeg" || parsed.format === "jpg";
  if (isJpeg && parsed.chromaSubsampling === "4:2:0") {
    score -= 18;
    issues.push({
      severity: "high",
      code: "JPEG_420_CHROMA_MOSQUITO_RISK",
      message: "Lossy JPEG with 4:2:0 chroma subsampling introduces DCT ringing and mosquito halos around 16th-note flags, dots, and staff lines.",
      fix: "Scan directly to lossless 8-bit Grayscale PNG or uncompressed/LZW TIFF instead of camera JPEG."
    });
    remediationSteps.push("Switch capture output from 4:2:0 JPEG to lossless 8-bit Grayscale PNG or TIFF.");
  } else if (isJpeg) {
    score -= 8;
    issues.push({
      severity: "medium",
      code: "LOSSY_JPEG_COMPRESSION",
      message: `Lossy JPEG (${parsed.chromaSubsampling}) adds high-frequency DCT ringing along crisp black engraving edges.`,
      fix: "Prefer lossless 8-bit Grayscale PNG or TIFF for archival OMR workflows."
    });
    remediationSteps.push("Export scanner master as lossless 8-bit Grayscale PNG or TIFF.");
  }

  // 5. Aspect-ratio keystone / perspective distortion check
  const imageAspect = parsed.widthPx / Math.max(1, parsed.heightPx);
  const expectedPortraitAspect = paper.widthMm / paper.heightMm;
  const expectedLandscapeAspect = paper.heightMm / paper.widthMm;
  const portraitDiff = Math.abs(imageAspect - expectedPortraitAspect) / expectedPortraitAspect;
  const landscapeDiff = Math.abs(imageAspect - expectedLandscapeAspect) / expectedLandscapeAspect;
  const aspectMismatchPct = round2(Math.min(portraitDiff, landscapeDiff) * 100);
  const orientation = portraitDiff <= landscapeDiff ? "portrait" : "landscape-spread";

  if (aspectMismatchPct > 6.5) {
    score -= 15;
    issues.push({
      severity: "high",
      code: "ASPECT_KEYSTONE_DISTORTION",
      message: `Image aspect ratio (${round3(imageAspect)}) diverges ${aspectMismatchPct}% from ${paper.label} (${round3(expectedPortraitAspect)}), indicating keystone tilt, heavy border crop, or two-page spread warp.`,
      fix: "Apply perspective dewarp + page-margin trim before running OMR staff-line tracking."
    });
    remediationSteps.push("Dewarp perspective keystone and split/trim page borders to match true sheet geometry.");
  } else if (aspectMismatchPct > 3.5) {
    score -= 5;
    issues.push({
      severity: "medium",
      code: "MINOR_ASPECT_DRIFT",
      message: `Aspect ratio differs ${aspectMismatchPct}% from standard ${paper.label}; check scanner glass alignment.`,
      fix: "Align sheet spine tightly against scanner corner stop."
    });
  }

  // 6. Bit-depth & color-mode hygiene
  if (parsed.bitDepth === 1 && effectiveDpi < 400) {
    score -= 14;
    issues.push({
      severity: "high",
      code: "BITONAL_LOW_DPI_BREAKAGE",
      message: `1-bit black-and-white scan at ${effectiveDpi} DPI breaks thin staff lines (< 1.5 px) and erodes augmentation dots.`,
      fix: "Use 8-bit grayscale at 300-400 DPI, or scan 1-bit CCITT Group 4 at >= 600 DPI."
    });
    remediationSteps.push("Scan in 8-bit grayscale instead of 1-bit thresholded B&W below 400 DPI.");
  } else if ((parsed.colorType === "rgb" || parsed.colorType === "rgba" || parsed.colorType === "ycbcr-rgb") && !isJpeg) {
    score -= 4;
    issues.push({
      severity: "info",
      code: "RGB_STORAGE_OVERHEAD",
      message: "24/32-bit color scan triples file size without improving OMR accuracy on black-and-white printed engraving.",
      fix: "Convert working OMR copy to 8-bit grayscale (keep RGB only for color pencil/ink manuscript preservation)."
    });
  }

  // 7. Skew check
  if (skewDeg > 1.5) {
    score -= 12;
    issues.push({
      severity: "high",
      code: "SEVERE_STAFF_SKEW",
      message: `Reported page skew (${round2(skewDeg)}°) exceeds OMR straight-staff tolerance (0.5°).`,
      fix: "Run sub-degree deskew (ScanTailor Advanced or ImageMagick -deskew 40%) prior to OMR."
    });
    remediationSteps.push(`Deskew page by ${round2(skewDeg)}° so horizontal staff lines sit within ±0.3°.`);
  } else if (skewDeg > 0.5) {
    score -= 5;
    issues.push({
      severity: "medium",
      code: "MILD_STAFF_SKEW",
      message: `Mild page skew (${round2(skewDeg)}°) may split wide orchestral systems during staff detection.`,
      fix: "Apply light deskew before feeding pages to Audiveris or PhotoScore."
    });
  }

  score = clamp(Math.round(score), 0, 100);
  let verdict = "READY";
  if (score < 55 || pxInterline < HARD_INTERLINE_COLLAPSE_PX) verdict = "OMR_BLOCKED";
  else if (score < 82) verdict = "NEEDS_PREFLIGHT";

  if (remediationSteps.length === 0) {
    remediationSteps.push(`Cleared for direct ${engine.label} import (${pxInterline} px/interline, lossless ${parsed.colorType}).`);
  }

  const sha256 = rawBytes
    ? sha256HexBytes(rawBytes)
    : sha256Hex(JSON.stringify({ filename, parsed, rastralId, paperFormatId, skewDeg }));

  return {
    version: ENGINE_VERSION,
    filename,
    sha256,
    readinessScore: score,
    verdict,
    metadata: {
      ...parsed,
      inferredDpiX,
      inferredDpiY,
      effectiveDpiX,
      effectiveDpiY,
      effectiveDpi,
      aspectRatio: round3(imageAspect),
      aspectMismatchPct,
      orientation,
      skewDeg: round2(skewDeg)
    },
    metrology: {
      rastralId,
      rastralLabel: rastral.label,
      paperFormatId,
      paperLabel: paper.label,
      omrEngine: engine.label,
      estimatedPxPerInterline: pxInterline,
      staffHeightPx: dpiCalc.selected.staffHeightPx,
      staffLineThicknessPx: dpiCalc.selected.staffLineThicknessPx,
      sixteenthBeamGapPx: dpiCalc.selected.sixteenthBeamGapPx,
      recommendedDpi: dpiCalc.thresholds.recommendedDpi
    },
    issues,
    remediationSteps
  };
}

// ============================================================================
// 3. Batch Archive Scan Manifest & Storage/Time Estimator
// ============================================================================
export function estimateArchiveBatchStorage(options = {}) {
  const pageCount = clamp(Math.round(Number(options.pageCount) || 48), 1, 50000);
  const dpi = clamp(Math.round(Number(options.dpi) || 400), 150, 2400);
  const paperFormatId = options.paperFormatId && PAPER_FORMATS[options.paperFormatId]
    ? options.paperFormatId
    : "concert-9x12";
  const paper = PAPER_FORMATS[paperFormatId];

  const formatId = options.formatId && ARCHIVE_FORMATS[options.formatId]
    ? options.formatId
    : "gray-8bit-png";
  const selectedFmt = ARCHIVE_FORMATS[formatId];

  const scannerTypeId = options.scannerType && SCANNER_SPEED_PROFILES[options.scannerType]
    ? options.scannerType
    : "flatbed-manual";
  const scanner = SCANNER_SPEED_PROFILES[scannerTypeId];

  const widthPx = Math.round(paper.widthIn * dpi);
  const heightPx = Math.round(paper.heightIn * dpi);
  const pixelsPerPage = widthPx * heightPx;

  const computeFormat = (fmt) => {
    const rawBytesPerPage = (pixelsPerPage * fmt.bitsPerPixel) / 8;
    const storedBytesPerPage = Math.round(rawBytesPerPage / fmt.compressionRatio);
    const totalBytes = storedBytesPerPage * pageCount;
    return {
      formatId: fmt.id,
      label: fmt.label,
      shortLabel: fmt.shortLabel,
      bitsPerPixel: fmt.bitsPerPixel,
      compressionRatio: fmt.compressionRatio,
      mbPerPage: round2(storedBytesPerPage / MIB),
      totalMb: round2(totalBytes / MIB),
      totalGb: round3(totalBytes / GIB),
      extension: fmt.extension,
      notes: fmt.notes
    };
  };

  const selected = computeFormat(selectedFmt);
  const formatComparison = Object.values(ARCHIVE_FORMATS).map(computeFormat);

  // Realistic scan sweep + page turn time
  const sweepSec = scanner.baseSecondsPerPageAt300 * Math.pow(dpi / 300, scanner.dpiTimeExponent);
  const secondsPerPage = round2(sweepSec + scanner.handlingSeconds);
  const totalSeconds = Math.round(secondsPerPage * pageCount);
  const totalMinutes = round2(totalSeconds / 60);
  const totalHours = round2(totalSeconds / 3600);

  const recommendedBitonalWarning = formatId === "bitonal-1bit-g4-tiff" && dpi < 400
    ? "Warning: 1-bit CCITT Group 4 below 400 DPI risks hairline staff dropouts; step up to 400-600 DPI or use 8-bit Grayscale PNG."
    : null;

  return {
    version: ENGINE_VERSION,
    inputs: {
      pageCount,
      dpi,
      paperFormatId,
      paperLabel: paper.label,
      formatId,
      scannerType: scannerTypeId,
      scannerLabel: scanner.label
    },
    geometry: {
      widthPx,
      heightPx,
      megapixelsPerPage: round2(pixelsPerPage / 1_000_000)
    },
    selected,
    formatComparison,
    timeEstimate: {
      secondsPerPage,
      totalSeconds,
      totalMinutes,
      totalHours,
      pagesPerMinute: round2(60 / Math.max(0.1, secondsPerPage))
    },
    recommendedBitonalWarning,
    archivePairTip: "Preservation workflow: archive 8-bit Grayscale PNG (or 24-bit TIFF for annotated manuscripts) and derive deskewed 8-bit PNG copies for OMR."
  };
}

// ============================================================================
// 4. Scanner Profile Compiler (SANE scanimage, macOS Image Capture, VueScan)
// ============================================================================
export function compileScannerProfile(options = {}) {
  const dpiReport = calculateStaffScanDpi({
    rastralId: options.rastralId || "rastral-3",
    paperFormatId: options.paperFormatId || "concert-9x12",
    omrEngine: options.omrEngine || "audiveris",
    dpi: options.dpi,
    hasCueNotes: options.hasCueNotes,
    denseBeams: options.denseBeams,
    bitonalTarget: options.formatId === "bitonal-1bit-g4-tiff"
  });

  const dpi = Number.isFinite(Number(options.dpi)) && Number(options.dpi) >= 150
    ? Math.round(Number(options.dpi))
    : dpiReport.thresholds.recommendedDpi;

  const formatId = options.formatId && ARCHIVE_FORMATS[options.formatId]
    ? options.formatId
    : "gray-8bit-png";
  const fmt = ARCHIVE_FORMATS[formatId];
  const paper = dpiReport.paperFormat;
  const rastral = dpiReport.rastral;
  const engine = dpiReport.omrEngine;
  const targetTool = ["sane", "image-capture", "vuescan"].includes(options.targetTool)
    ? options.targetTool
    : "sane";

  const prefix = String(options.outputPrefix || "score-page").replace(/[^A-Za-z0-9._-]/g, "-");
  const device = String(options.scannerDevice || "escl:http://127.0.0.1:8080").replace(/[`$;&|<>]/g, "");

  const saneMode = formatId === "bitonal-1bit-g4-tiff"
    ? "Lineart"
    : formatId === "rgb-24bit-archival-tiff"
      ? "Color"
      : "Gray";
  const saneFormat = fmt.extension === ".png" ? "png" : "tiff";

  const saneScript = [
    "#!/usr/bin/env bash",
    `# ScoreDPI v${ENGINE_VERSION} — SANE scanimage OMR Profile`,
    `# Score: ${rastral.label} on ${paper.label} -> ${dpi} DPI (${dpiReport.selected.pxPerInterline} px/interline for ${engine.label})`,
    "set -euo pipefail",
    "",
    `SCANNER_DEVICE="${device}"`,
    `OUT_DIR="./scans-${prefix}"`,
    'mkdir -p "$OUT_DIR"',
    "",
    "scanimage \\",
    '  --device-name="$SCANNER_DEVICE" \\',
    `  --mode="${saneMode}" \\`,
    `  --resolution=${dpi} \\`,
    `  --format=${saneFormat} \\`,
    `  -x ${round2(paper.widthMm)} -y ${round2(paper.heightMm)} \\`,
    `  --batch="$OUT_DIR/${prefix}-%04d${fmt.extension}" \\`,
    "  --batch-prompt",
    "",
    `# Post-scan deskew check (requires ImageMagick or ScanTailor Advanced):`,
    `# magick "$OUT_DIR/${prefix}-0001${fmt.extension}" -deskew 40% -strip -units PixelsPerInch -density ${dpi} "$OUT_DIR/${prefix}-0001-deskewed.png"`,
    ""
  ].join("\n");

  const macosGuide = [
    `# ScoreDPI v${ENGINE_VERSION} — macOS Image Capture & Preview OMR Profile`,
    `# Target: ${rastral.label} | ${paper.label} | ${dpi} DPI | ${engine.label}`,
    "",
    "1. Open /System/Applications/Image Capture.app and click 'Show Details'.",
    `2. Scan Mode:       Flatbed (or Document Feeder for unbound ${paper.shortLabel} parts)`,
    `3. Kind:            ${formatId === "bitonal-1bit-g4-tiff" ? "Text (1-bit B&W)" : formatId === "rgb-24bit-archival-tiff" ? "Color (24-bit)" : "Black & White -> Grayscale (8-bit)"}`,
    `4. Resolution:      ${dpi} dpi  (yields ${dpiReport.selected.pxPerInterline} px/interline)`,
    `5. Size:            ${round2(paper.widthMm)} mm x ${round2(paper.heightMm)} mm (${paper.widthIn}" x ${paper.heightIn}")`,
    `6. Format:          ${fmt.extension === ".png" ? "PNG (lossless)" : "TIFF (uncompressed/LZW)"} — NEVER select JPEG`,
    "7. Image Correction: None (disable Auto-Enhance, Descreen, and Dust Removal so thin stems stay intact)",
    "8. Combine into single document: OFF (keep per-page lossless masters for OMR preflight)",
    "",
    "# Optional macOS built-in sips verification command:",
    `sips -g pixelWidth -g pixelHeight -g dpiWidth -g dpiHeight "./${prefix}-0001${fmt.extension}"`,
    ""
  ].join("\n");

  const vueScanBits = formatId === "bitonal-1bit-g4-tiff" ? 1 : formatId === "rgb-24bit-archival-tiff" ? 24 : 8;
  const vueScanIni = [
    `# ScoreDPI v${ENGINE_VERSION} — VueScan Profile (.ini)`,
    `# ${rastral.label} | ${paper.label} | ${dpi} DPI (${dpiReport.selected.pxPerInterline} px/interline)`,
    "[Input]",
    "Source=Flatbed",
    "Mode=Flatbed",
    `Media=${formatId === "bitonal-1bit-g4-tiff" ? "Text" : "Image"}`,
    `BitsPerPixel=${vueScanBits}`,
    `ScanResolution=${dpi}`,
    "AutoSkew=1",
    "",
    "[Crop]",
    "CropSize=Manual",
    `XSize=${round2(paper.widthMm)}`,
    `YSize=${round2(paper.heightMm)}`,
    "PreviewArea=Maximum",
    "",
    "[Filter]",
    "Sharpen=0",
    "Descreen=0",
    "GrainReduction=None",
    "RestoreFading=0",
    "",
    "[Output]",
    "DefaultFolder=./scans",
    `PrintedSize=ScanSize`,
    `TIFFFile=${fmt.extension === ".tif" ? 1 : 0}`,
    `TIFFCompression=${formatId === "bitonal-1bit-g4-tiff" ? "G4" : "Off"}`,
    `PNGFile=${fmt.extension === ".png" ? 1 : 0}`,
    "JPEGFile=0",
    `TIFFFileName=${prefix}-0001+.tif`,
    `PNGFileName=${prefix}-0001+.png`,
    ""
  ].join("\n");

  const profiles = {
    sane: {
      id: "sane",
      label: "SANE scanimage",
      filename: `${prefix}-scanimage.sh`,
      content: saneScript,
      sha256: sha256Hex(saneScript)
    },
    "image-capture": {
      id: "image-capture",
      label: "macOS Image Capture",
      filename: `${prefix}-macos-image-capture.txt`,
      content: macosGuide,
      sha256: sha256Hex(macosGuide)
    },
    vuescan: {
      id: "vuescan",
      label: "VueScan .ini",
      filename: `${prefix}-vuescan.ini`,
      content: vueScanIni,
      sha256: sha256Hex(vueScanIni)
    }
  };

  return {
    version: ENGINE_VERSION,
    targetTool,
    primary: profiles[targetTool],
    profiles,
    metrology: {
      rastralId: rastral.id,
      rastralLabel: rastral.label,
      paperFormatId: paper.id,
      paperLabel: paper.label,
      omrEngine: engine.label,
      dpi,
      pxPerInterline: dpiReport.selected.pxPerInterline,
      status: dpiReport.selected.status,
      formatLabel: fmt.label
    }
  };
}
