#!/usr/bin/env node
/**
 * ScoreDPI Stdio JSON-RPC 2.0 MCP Server (v1.0.0)
 *
 * Exposes 4 deterministic offline sheet-music scan & OMR preflight tools:
 *   1. calculate_staff_scan_dpi
 *   2. audit_score_image_readiness
 *   3. estimate_archive_batch_storage
 *   4. compile_scanner_profile
 */
import readline from "node:readline";
import {
  ENGINE_VERSION,
  RASTRAL_CATALOG,
  PAPER_FORMATS,
  OMR_ENGINES,
  ARCHIVE_FORMATS,
  SCANNER_SPEED_PROFILES,
  FLIGHTCHECK_SPECIMENS,
  calculateStaffScanDpi,
  auditScoreImageReadiness,
  estimateArchiveBatchStorage,
  compileScannerProfile
} from "./core.mjs";

const SERVER_INFO = {
  name: "scoredpi-sheet-music-mcp",
  version: ENGINE_VERSION
};

const PROTOCOL_VERSION = "2024-11-05";

export const MCP_TOOLS = [
  {
    name: "calculate_staff_scan_dpi",
    description:
      "Calculate exact pixels-per-interline (px/space), staff-line thickness, 16th-note beam gap, and required optical scanner DPI (300/400/600/1200) across Rastral #0-#8 staff heights and standard sheet-music paper formats for Audiveris, PhotoScore, SmartScore, and MuseScore PDF import.",
    inputSchema: {
      type: "object",
      properties: {
        rastralId: {
          type: "string",
          enum: Object.keys(RASTRAL_CATALOG),
          default: "rastral-3",
          description: "Standard music engraving rastral size (#0 9.2mm down to #8 3.7mm)."
        },
        customStaffHeightMm: {
          type: "number",
          description: "Optional measured 5-line staff height in millimeters (2.0-16.0 mm)."
        },
        paperFormatId: {
          type: "string",
          enum: Object.keys(PAPER_FORMATS),
          default: "concert-9x12",
          description: "Physical sheet music paper format."
        },
        omrEngine: {
          type: "string",
          enum: Object.keys(OMR_ENGINES),
          default: "audiveris",
          description: "Target Optical Music Recognition (OMR) engine."
        },
        dpi: {
          type: "number",
          description: "Optional candidate scanner DPI to evaluate (defaults to computed optimal DPI)."
        },
        hasCueNotes: {
          type: "boolean",
          default: false,
          description: "True if score contains smaller 65-72% cue notes or ossia staves."
        },
        denseBeams: {
          type: "boolean",
          default: false,
          description: "True if score has dense 16th/32nd beaming or narrow grace-note passages."
        },
        bitonalTarget: {
          type: "boolean",
          default: false,
          description: "True if scanning directly to 1-bit black-and-white instead of 8-bit grayscale."
        }
      }
    }
  },
  {
    name: "audit_score_image_readiness",
    description:
      "Parse binary PNG (IHDR + pHYs) or JPEG (SOF0/SOF2 + JFIF/EXIF + chroma subsampling) headers or explicit metadata purely offline, compute SHA-256, detect sub-300-DPI resamples, 4:2:0 mosquito noise, keystone aspect distortion, and return a 0-100 OMR readiness score with concrete remediation steps.",
    inputSchema: {
      type: "object",
      properties: {
        base64: {
          type: "string",
          description: "Base64-encoded PNG or JPEG binary image payload."
        },
        preset: {
          type: "string",
          enum: Object.keys(FLIGHTCHECK_SPECIMENS),
          description: "Optional built-in binary specimen preset id for deterministic testing."
        },
        filename: {
          type: "string",
          default: "score-page.png"
        },
        widthPx: { type: "number" },
        heightPx: { type: "number" },
        dpiX: { type: "number" },
        dpiY: { type: "number" },
        format: { type: "string", enum: ["png", "jpeg", "tiff"] },
        bitDepth: { type: "number" },
        colorType: { type: "string" },
        chromaSubsampling: { type: "string" },
        rastralId: {
          type: "string",
          enum: Object.keys(RASTRAL_CATALOG),
          default: "rastral-3"
        },
        paperFormatId: {
          type: "string",
          enum: Object.keys(PAPER_FORMATS),
          default: "concert-9x12"
        },
        omrEngine: {
          type: "string",
          enum: Object.keys(OMR_ENGINES),
          default: "audiveris"
        },
        skewDeg: {
          type: "number",
          default: 0,
          description: "Optional measured page rotation skew in degrees."
        }
      }
    }
  },
  {
    name: "estimate_archive_batch_storage",
    description:
      "Estimate archival digitization storage (MB/GB) and scanning time across 8-bit Grayscale PNG, 1-bit CCITT Group 4 TIFF, 8-bit Uncompressed TIFF, and 24-bit RGB Archival TIFF for flatbed, overhead, or ADF workflows.",
    inputSchema: {
      type: "object",
      properties: {
        pageCount: { type: "number", default: 48 },
        dpi: { type: "number", default: 400 },
        paperFormatId: {
          type: "string",
          enum: Object.keys(PAPER_FORMATS),
          default: "concert-9x12"
        },
        formatId: {
          type: "string",
          enum: Object.keys(ARCHIVE_FORMATS),
          default: "gray-8bit-png"
        },
        scannerType: {
          type: "string",
          enum: Object.keys(SCANNER_SPEED_PROFILES),
          default: "flatbed-manual"
        }
      }
    }
  },
  {
    name: "compile_scanner_profile",
    description:
      "Compile ready-to-use SANE scanimage shell script, macOS Image Capture step profile, and VueScan .ini configuration matched to the target rastral size, paper format, and OMR engine, with SHA-256 checksums.",
    inputSchema: {
      type: "object",
      properties: {
        rastralId: {
          type: "string",
          enum: Object.keys(RASTRAL_CATALOG),
          default: "rastral-3"
        },
        paperFormatId: {
          type: "string",
          enum: Object.keys(PAPER_FORMATS),
          default: "concert-9x12"
        },
        omrEngine: {
          type: "string",
          enum: Object.keys(OMR_ENGINES),
          default: "audiveris"
        },
        dpi: { type: "number" },
        formatId: {
          type: "string",
          enum: Object.keys(ARCHIVE_FORMATS),
          default: "gray-8bit-png"
        },
        targetTool: {
          type: "string",
          enum: ["sane", "image-capture", "vuescan"],
          default: "sane"
        },
        scannerDevice: {
          type: "string",
          default: "escl:http://127.0.0.1:8080"
        },
        outputPrefix: {
          type: "string",
          default: "score-page"
        },
        hasCueNotes: { type: "boolean", default: false },
        denseBeams: { type: "boolean", default: false }
      }
    }
  }
];

function executeTool(name, args = {}) {
  switch (name) {
    case "calculate_staff_scan_dpi":
      return calculateStaffScanDpi(args);
    case "audit_score_image_readiness":
      return auditScoreImageReadiness(args);
    case "estimate_archive_batch_storage":
      return estimateArchiveBatchStorage(args);
    case "compile_scanner_profile":
      return compileScannerProfile(args);
    default:
      throw new Error(`Unknown tool: ${name}`);
  }
}

export function handleJsonRpcMessage(msg) {
  if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
    return {
      jsonrpc: "2.0",
      id: msg?.id ?? null,
      error: { code: -32600, message: "Invalid JSON-RPC 2.0 request" }
    };
  }

  const { id, method, params } = msg;

  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return null;
  }

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO
      }
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS }
    };
  }

  if (method === "tools/call") {
    try {
      const toolName = params?.name;
      const toolArgs = params?.arguments || {};
      const payload = executeTool(toolName, toolArgs);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify(payload, null, 2)
            }
          ],
          structuredContent: payload,
          isError: false
        }
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [
            {
              type: "text",
              text: JSON.stringify({ error: err.message })
            }
          ],
          isError: true
        }
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}

function startStdioServer() {
  const rl = readline.createInterface({
    input: process.stdin,
    crlfDelay: Infinity
  });

  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let parsed;
    try {
      parsed = JSON.parse(trimmed);
    } catch {
      process.stdout.write(
        JSON.stringify({
          jsonrpc: "2.0",
          id: null,
          error: { code: -32700, message: "Parse error" }
        }) + "\n"
      );
      return;
    }

    const response = handleJsonRpcMessage(parsed);
    if (response !== null) {
      process.stdout.write(JSON.stringify(response) + "\n");
    }
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  startStdioServer();
}
