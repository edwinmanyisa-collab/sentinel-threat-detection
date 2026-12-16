import { createApp } from "../server/app.js";
import { config } from "../server/config.js";

const app = createApp();

if (process.env.VERCEL !== "1") {
  app.listen(config.port, () => {
    console.log(`API listening on http://localhost:${config.port}`);
  });
}

export default app;
