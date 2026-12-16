import { randomUUID } from "node:crypto";
import { getDb } from "../db.js";

export async function saveIncident(incident) {
  const record = {
    id: `INC-${randomUUID().slice(0, 8).toUpperCase()}`,
    createdAt: new Date(),
    updatedAt: new Date(),
    status: "open",
    source: "URL scanner",
    ...incident,
  };
  const db = await getDb();
  if (db) await db.collection("incidents").insertOne(record);
  const { _id, ...publicRecord } = record;
  return publicRecord;
}

export async function listIncidents({ limit = 25, severity, status } = {}) {
  const db = await getDb();
  if (!db) return [];

  const filter = {};
  if (severity) filter.severity = severity;
  if (status) filter.status = status;

  return db
    .collection("incidents")
    .find(filter, { projection: { _id: 0 } })
    .sort({ createdAt: -1 })
    .limit(limit)
    .toArray();
}

export async function updateIncidentStatus(id, status) {
  const db = await getDb();
  if (!db) return null;

  const result = await db.collection("incidents").findOneAndUpdate(
    { id },
    { $set: { status, updatedAt: new Date() } },
    { projection: { _id: 0 }, returnDocument: "after" },
  );
  return result;
}
