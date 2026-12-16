import { MongoClient } from "mongodb";
import { config } from "./config.js";

let client;
let database;
let indexesPromise;
let connectionFailureAt;
const retryDelayMs = 30_000;

async function ensureIndexes(db) {
  if (!indexesPromise) {
    indexesPromise = Promise.all([
      db.collection("incidents").createIndexes([
        { key: { id: 1 }, unique: true, name: "incident_id_unique" },
        { key: { createdAt: -1 }, name: "incident_created_at" },
        { key: { severity: 1, status: 1 }, name: "incident_severity_status" },
        { key: { eventId: 1 }, unique: true, sparse: true, name: "incident_event_unique" },
      ]),
      db.collection("security_datasets").createIndexes([
        { key: { id: 1 }, unique: true, name: "dataset_id_unique" },
        { key: { provider: 1 }, name: "dataset_provider" },
        { key: { ingestedAt: -1 }, name: "dataset_ingested_at" },
      ]),
      db.collection("network_events").createIndexes([
        { key: { id: 1 }, unique: true, name: "network_event_id_unique" },
        { key: { timestamp: -1 }, name: "network_event_timestamp" },
        { key: { sourceIp: 1, timestamp: -1 }, name: "network_event_source_time" },
        { key: { riskScore: -1 }, name: "network_event_risk" },
      ]),
    ]);
  }
  await indexesPromise;
}

export async function getDb() {
  if (!config.mongoUri) {
    return null;
  }

  if (connectionFailureAt && Date.now() - connectionFailureAt < retryDelayMs) {
    return null;
  }

  if (!database) {
    try {
      client = new MongoClient(config.mongoUri, {
        serverSelectionTimeoutMS: 8_000,
        connectTimeoutMS: 8_000,
      });
      await client.connect();
      database = client.db(config.mongoDb);
      await ensureIndexes(database);
      connectionFailureAt = undefined;
    } catch (error) {
      connectionFailureAt = Date.now();
      if (client) await client.close().catch(() => {});
      client = undefined;
      database = undefined;
      console.error("MongoDB connection unavailable:", error.message);
      return null;
    }
  }

  return database;
}

export async function closeDb() {
  if (client) {
    await client.close();
    client = undefined;
    database = undefined;
    indexesPromise = undefined;
    connectionFailureAt = undefined;
  }
}
