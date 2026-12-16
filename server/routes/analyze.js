import { Router } from "express";
import { z } from "zod";
import { analyzeIndicator } from "../services/analyzer.js";
import { saveIncident } from "../services/incidents.js";

const router = Router();
const schema = z.object({ target: z.string().trim().min(3).max(500), type: z.enum(["url", "domain"]).default("url") });

router.post("/", async (request, response, next) => {
  const parsed = schema.safeParse(request.body);
  if (!parsed.success) return response.status(400).json({ error: "Enter a valid URL or domain between 3 and 500 characters." });
  try {
    const assessment = await analyzeIndicator(parsed.data.target);
    const incident = await saveIncident({
      title: assessment.severity === "critical" || assessment.severity === "high" ? "Suspicious indicator detected" : "Indicator reviewed",
      target: parsed.data.target,
      type: parsed.data.type,
      ...assessment,
    });
    return response.json(incident);
  } catch (error) {
    return next(error);
  }
});

export default router;
