import { randomUUID } from "node:crypto";
import { getDb } from "../db.js";
import { saveIncident } from "./incidents.js";

const suspiciousPorts = new Set([22, 23, 445, 3389, 5900, 4444, 1337, 31337]);
const memoryEvents = [];
const memoryIncidentEventIds = new Set();

function severityFor(score) {
  if (score >= 75) return "critical";
  if (score >= 45) return "high";
  if (score >= 25) return "medium";
  return "low";
}

function baseDetection(event) {
  const indicators = [];
  let riskScore = 0;

  if (suspiciousPorts.has(event.destinationPort)) {
    indicators.push("Sensitive or commonly abused destination port");
    riskScore += 35;
  }
  if (event.bytesSent + event.bytesReceived >= 100_000_000) {
    indicators.push("Very large transfer volume");
    riskScore += 28;
  } else if (event.bytesSent + event.bytesReceived >= 10_000_000) {
    indicators.push("Large transfer volume");
    riskScore += 16;
  }
  if (event.durationMs >= 300_000) {
    indicators.push("Long-lived network connection");
    riskScore += 15;
  }
  if (event.action === "blocked") {
    indicators.push("Connection was blocked");
    riskScore += 10;
  }
  if (event.flags === "SYN" && event.destinationPort !== 80 && event.destinationPort !== 443) {
    indicators.push("Unanswered SYN attempt");
    riskScore += 12;
  }

  return { indicators, riskScore };
}

async function getPortScanScore(sourceIp, timestamp) {
  const db = await getDb();
  const windowStart = new Date(timestamp.getTime() - 5 * 60_000);

  if (!db) {
    const ports = new Set(
      memoryEvents
        .filter(
          (event) =>
            event.sourceIp === sourceIp &&
            event.timestamp >= windowStart &&
            event.timestamp <= timestamp,
        )
        .map((event) => event.destinationPort),
    );
    return ports.size;
  }

  const ports = await db.collection("network_events").distinct("destinationPort", {
    sourceIp,
    timestamp: { $gte: windowStart, $lte: timestamp },
  });
  return ports.length;
}

export async function ingestNetworkEvents(events) {
  const db = await getDb();
  const normalized = events.map((event) => ({
    ...event,
    id: event.id || `EVT-${randomUUID().slice(0, 12).toUpperCase()}`,
    timestamp: new Date(event.timestamp),
    ingestedAt: new Date(),
  }));

  if (db) {
    await db.collection("network_events").bulkWrite(
      normalized.map((event) => ({
        updateOne: {
          filter: { id: event.id },
          update: { $setOnInsert: event },
          upsert: true,
        },
      })),
      { ordered: false },
    );
  } else {
    for (const event of normalized) {
      if (!memoryEvents.some((stored) => stored.id === event.id)) {
        memoryEvents.push(event);
      }
    }
  }

  const detections = [];
  for (const event of normalized) {
    const detection = baseDetection(event);
    const distinctPorts = await getPortScanScore(event.sourceIp, event.timestamp);

    if (distinctPorts >= 20) {
      detection.indicators.push("Port scan: 20+ destinations in 5 minutes");
      detection.riskScore += 45;
    } else if (distinctPorts >= 10) {
      detection.indicators.push("Possible port scan: 10+ destinations in 5 minutes");
      detection.riskScore += 28;
    }

    detection.riskScore = Math.min(detection.riskScore, 100);
    detection.severity = severityFor(detection.riskScore);
    detection.classification =
      detection.riskScore >= 45 ? "suspicious" : detection.riskScore >= 25 ? "review" : "benign";

    const enriched = {
      ...event,
      ...detection,
      analyzedAt: new Date(),
      distinctPortsInWindow: distinctPorts,
    };

    if (db) {
      await db.collection("network_events").updateOne(
        { id: event.id },
        { $set: detection },
      );
    } else {
      const stored = memoryEvents.find((candidate) => candidate.id === event.id);
      if (stored) Object.assign(stored, detection);
    }

    if (detection.riskScore >= 50) {
      const db = await getDb();
      const existingIncident =
        db &&
        (await db.collection("incidents").findOne(
          { eventId: event.id },
          { projection: { id: 1 } },
        ));

      if (!existingIncident && !memoryIncidentEventIds.has(event.id)) {
        const incident = await saveIncident({
        title:
          distinctPorts >= 10
            ? "Possible network reconnaissance"
            : "Suspicious network activity",
        source: "Network IDS",
        target: `${event.sourceIp} -> ${event.destinationIp}:${event.destinationPort}`,
        severity: detection.severity,
        confidence: Math.min(98, 55 + detection.riskScore / 2),
        explanation:
          "The event exceeded the network anomaly threshold. Review the source, destination, and surrounding telemetry.",
        indicators: detection.indicators,
        eventId: event.id,
        });
        enriched.incidentId = incident.id;
        memoryIncidentEventIds.add(event.id);
      }
    }

    detections.push(enriched);
  }

  return detections;
}

export async function getNetworkSummary() {
  const db = await getDb();
  const since = new Date(Date.now() - 24 * 60 * 60_000);

  if (!db) {
    const events = memoryEvents.filter((event) => event.timestamp >= since);
    return summarize(events);
  }

  const events = await db
    .collection("network_events")
    .find({ timestamp: { $gte: since } })
    .project({ _id: 0 })
    .sort({ timestamp: -1 })
    .limit(1000)
    .toArray();
  return summarize(events);
}

function summarize(events) {
  const sourceCounts = new Map();
  for (const event of events) {
    sourceCounts.set(event.sourceIp, (sourceCounts.get(event.sourceIp) || 0) + 1);
  }

  return {
    eventsAnalyzed: events.length,
    suspiciousEvents: events.filter((event) => event.riskScore >= 50).length,
    criticalEvents: events.filter((event) => event.severity === "critical").length,
    totalBytes: events.reduce(
      (total, event) => total + event.bytesSent + event.bytesReceived,
      0,
    ),
    topSources: [...sourceCounts.entries()]
      .sort((left, right) => right[1] - left[1])
      .slice(0, 5)
      .map(([sourceIp, count]) => ({ sourceIp, events: count })),
    recentEvents: events.slice(0, 10),
  };
}
