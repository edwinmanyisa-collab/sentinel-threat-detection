import cors from "cors";
import express from "express";
import rateLimit from "express-rate-limit";
import helmet from "helmet";
import { config } from "./config.js";
import { getDb } from "./db.js";
import analyzeRouter from "./routes/analyze.js";
import incidentsRouter from "./routes/incidents.js";
import datasetsRouter from "./routes/datasets.js";
import networkRouter from "./routes/network.js";

export function createApp() {
  const app = express();
  app.set("trust proxy", 1);
  app.use(helmet({ crossOriginResourcePolicy: { policy: "cross-origin" } }));
  app.use(cors({
    origin(origin, callback) {
      if (!origin || config.allowedOrigins.includes(origin)) return callback(null, true);
      callback(new Error("Origin is not allowed."));
    },
  }));
  app.use(express.json({ limit: "32kb" }));
  app.use("/api", rateLimit({ windowMs: 60_000, limit: 60, standardHeaders: "draft-7", legacyHeaders: false }));
  app.get("/api/health", async (_request, response, next) => {
    try {
      const db = await getDb();
      return response.json({
        status: "ok",
        mode: db ? "mongodb" : "in-memory",
        database: db
          ? "connected"
          : config.mongoUri
            ? "unavailable"
            : "not-configured",
        ai: config.hfToken ? "hugging-face" : "heuristic",
      });
    } catch (error) {
      return next(error);
    }
  });
  app.use("/api/analyze", analyzeRouter);
  app.use("/api/incidents", incidentsRouter);
  app.use("/api/datasets", datasetsRouter);
  app.use("/api/network", networkRouter);
  app.use((error, _request, response, _next) => {
    console.error(error);
    const status = error.message === "Origin is not allowed." ? 403 : 500;
    response.status(status).json({ error: status === 403 ? "Origin is not allowed." : "The threat analysis service is unavailable." });
  });
  return app;
}
