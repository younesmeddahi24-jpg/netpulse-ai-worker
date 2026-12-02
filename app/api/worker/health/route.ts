import os from "node:os";
import { NextResponse } from "next/server";
import {
  getNmapBinary,
  getTsharkBinary,
  getWorkerCorsHeaders,
  probeBinary,
} from "@/lib/cloudWorker";

export const runtime = "nodejs";

export async function OPTIONS(req: Request) {
  return new NextResponse(null, { status: 204, headers: getWorkerCorsHeaders(req) });
}

export async function GET(req: Request) {
  const [nmap, tshark] = await Promise.all([
    probeBinary(getNmapBinary(), ["--version"]),
    probeBinary(getTsharkBinary(), ["--version"]),
  ]);

  return NextResponse.json(
    {
      workerOnline: true,
      runtime: "docker-cloud-worker",
      osPlatform: os.platform(),
      nmapInstalled: nmap.installed,
      nmapVersion: nmap.version,
      tsharkInstalled: tshark.installed,
      tsharkVersion: tshark.version,
    },
    { status: 200, headers: getWorkerCorsHeaders(req) }
  );
}
