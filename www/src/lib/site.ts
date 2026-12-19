/** Site-wide constants shared by the landing page, blog and contact pages. */
export const SITE_URL = "https://www.wslvault.org";
export const SITE_NAME = "WSLVault";
export const GITHUB = "https://github.com/bwalia/wslvault";
export const DOCS = `${GITHUB}/tree/main/docs`;
export const SITE_VERSION = process.env.NEXT_PUBLIC_SITE_VERSION || "dev";
export const SITE_SHA = process.env.NEXT_PUBLIC_SITE_SHA || "";
