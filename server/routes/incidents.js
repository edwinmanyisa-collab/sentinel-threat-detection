import { Router } from "express";
import { z } from "zod";
import { listIncidents, updateIncidentStatus } from "../services/incidents.js";

const router = Router();
const listSchema = z.object({
  limit: z.coerce.number().int().min(1).max(100).default(25),
  severity: z.enum(["critical", "high", "medium", "low"]).optional(),
  status: z.enum(["open", "investigating", "contained", "resolved"]).optional(),
});
const updateSchema = z.object({
  status: z.enum(["open", "investigating", "contained", "resolved"]),
});

router.get("/", async (request, response, next) => {
  const parsed = listSchema.safeParse(request.query);
  if (!parsed.success) {
    return response.status(400).json({ error: "Invalid incident filters." });
  }

  try {
    const incidents = await listIncidents(parsed.data);
    return response.json({ incidents });
  } catch (error) {
    return next(error);
  }
});

router.patch("/:id/status", async (request, response, next) => {
  const parsed = updateSchema.safeParse(request.body);
  if (!parsed.success) {
    return response.status(400).json({ error: "Invalid incident status." });
  }

  try {
    const incident = await updateIncidentStatus(request.params.id, parsed.data.status);
    if (!incident) {
      return response.status(404).json({ error: "Incident not found." });
    }
    return response.json(incident);
  } catch (error) {
    return next(error);
  }
});

export default router;
