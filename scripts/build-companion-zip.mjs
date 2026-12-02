import fs from "node:fs";
import path from "node:path";
import JSZip from "jszip";

const root = process.cwd();
const companionDir = path.join(root, "companion");
const outPath = path.join(root, "public", "netpulse-companion.zip");

const zip = new JSZip();
const folder = zip.folder("netpulse-companion");
if (!folder) throw new Error("Failed to create ZIP folder");

folder.file("START-WINDOWS.bat", fs.readFileSync(path.join(companionDir, "START-WINDOWS.bat"), "utf8"));
folder.file("install.ps1", fs.readFileSync(path.join(companionDir, "install.ps1"), "utf8"));
folder.file("install.sh", fs.readFileSync(path.join(companionDir, "install.sh"), "utf8"), {
  unixPermissions: "755",
});
folder.file("netpulse-agent.js", fs.readFileSync(path.join(companionDir, "netpulse-agent.js"), "utf8"));
folder.file(
  "README.txt",
  `NetPulse AI Local Power Companion (by Zytron)\n\nWindows: Dubbelklik op START-WINDOWS.bat\nmacOS/Linux: chmod +x ./install.sh && ./install.sh\n\nZodra het venster open staat, herkent https://netpulse-ai-zytron.web.app de agent automatisch binnen 3 seconden!\n`
);

const buf = await zip.generateAsync({ type: "nodebuffer", compression: "DEFLATE" });
fs.mkdirSync(path.dirname(outPath), { recursive: true });
fs.writeFileSync(outPath, buf);
console.log(`Built ${outPath} (${buf.length} bytes)`);
