import sitemap from "@astrojs/sitemap";
import { defineConfig } from "astro/config";

export default defineConfig({
  site: "https://dbrrt.github.io",
  base: "/swivy",
  trailingSlash: "always",
  devToolbar: { enabled: false },
  integrations: [sitemap()],
});
