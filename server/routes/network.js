import { isIP } from "node:net";
import { Router } from "express";
import { z } from "zod";
import { getNetworkSummary, ingestNetworkEvents } from "../services/networkDetector.js";

const router = Router();
const eventSchema = z.object({
  id: z.string().trim().min(3).max(80).optional(),
  timestamp: z.coerce.date(),
  sourceIp: z.string().refine((value) => isIP(value) > 0, "sourceIp must be a valid IP address"),
  destinationIp: z.string().refine((value) => isIP(value) > 0, "destinationIp must be a valid IP address"),
  protocol: z.enum(["TCP", "UDP", "ICMP"]),
  destinationPort: z.number().int().min(0).max(65535),
  bytesSent: z.number().int().min(0).max(1_000_000_000),
  bytesReceived: z.number().int().min(0).max(1_000_000_000),
  durationMs: z.number().int().min(0).max(86_400_000),
  action: z.enum(["allowed", "blocked", "logged"]),
  flags: z.string().trim().max(40).optional().default(""),
});
const ingestSchema = z.object({
  events: z.array(eventSchema).min(1).max(100),
});

router.post("/events", async (request, response, next) => {
  const parsed = ingestSchema.safeParse(request.body);
  if (!parsed.success) {
    return response.status(400).json({
      error: "Provide 1-100 valid network events.",
      issues: parsed.error.issues.map((issue) => issue.message),
    });
  }

  try {
    const detections = await ingestNetworkEvents(parsed.data.events);
    return response.status(201).json({
      accepted: detections.length,
      detections,
    });
  } catch (error) {
    return next(error);
  }
});

router.get("/summary", async (_request, response, next) => {
  try {
    return response.json(await getNetworkSummary());
  } catch (error) {
    return next(error);
  }
});

export default router;
