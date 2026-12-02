import fs from "node:fs/promises";
import path from "node:path";
import JSZip from "jszip";
import { NextResponse } from "next/server";

export const runtime = "nodejs";

export async function GET(request: Request) {
  try {
    const companionDir = path.join(process.cwd(), "companion");
    const [agentJs, installPs1, installSh, startBat] = await Promise.all([
      fs.readFile(path.join(companionDir, "netpulse-agent.js"), "utf8"),
      fs.readFile(path.join(companionDir, "install.ps1"), "utf8"),
      fs.readFile(path.join(companionDir, "install.sh"), "utf8"),
      fs.readFile(path.join(companionDir, "START-WINDOWS.bat"), "utf8"),
    ]);

    const readme = `# NetPulse AI Local Power Companion (by Zytron)

Runs a local HTTP companion on \`http://127.0.0.1:47890\` executing real \`nmap\` and \`tshark\` audits.

## Quick Start

### Windows (PowerShell — Run as Administrator for OS Fingerprinting)
\`\`\`powershell
powershell -ExecutionPolicy Bypass -File .\\install.ps1
\`\`\`

### macOS / Linux
\`\`\`bash
chmod +x ./install.sh && ./install.sh
\`\`\`
`;

    const url = new URL(request.url);
    if (url.searchParams.get("format") === "json") {
      return NextResponse.json({
        files: {
          "netpulse-agent.js": agentJs,
          "install.ps1": installPs1,
          "install.sh": installSh,
          "README.md": readme,
        },
      });
    }

    const zip = new JSZip();
    const folder = zip.folder("netpulse-companion");
    if (!folder) {
      throw new Error("Failed to initialize ZIP archive.");
    }

    folder.file("START-WINDOWS.bat", startBat);
    folder.file("netpulse-agent.js", agentJs);
    folder.file("install.ps1", installPs1);
    folder.file("install.sh", installSh, { unixPermissions: "755" });
    folder.file("README.md", readme);

    const zipBuffer = await zip.generateAsync({
      type: "nodebuffer",
      compression: "DEFLATE",
    });

    return new NextResponse(new Uint8Array(zipBuffer), {
      status: 200,
      headers: {
        "Content-Type": "application/zip",
        "Content-Disposition": 'attachment; filename="netpulse-companion.zip"',
        "Cache-Control": "no-store",
      },
    });
  } catch (err) {
    return NextResponse.json(
      {
        error:
          err instanceof Error
            ? err.message
            : "Failed to package NetPulse companion bundle.",
      },
      { status: 500 }
    );
  }
}
