/**
 * Release health for Ring Promoter and the deploy smoke test:
 * {"status":"ok","version":"<image tag>","environment":"<ring>"}.
 * APP_VERSION and APP_ENV come from the Helm chart (deploy/helm/wslvault-www).
 */
export const dynamic = "force-dynamic";

export function GET() {
  return Response.json(
    {
      status: "ok",
      version: process.env.APP_VERSION || "dev",
      environment: process.env.APP_ENV || "dev",
    },
    { headers: { "cache-control": "no-store" } },
  );
}
