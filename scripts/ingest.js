import { config } from "../server/config.js";
import { getDb, closeDb } from "../server/db.js";

function cleanHtml(value = "") {
  return value.replace(/<[^>]*>/g, " ").replace(/\s+/g, " ").trim();
}

async function fetchZenodoRecords() {
  const url = new URL("https://zenodo.org/api/records");
  url.searchParams.set("q", config.zenodoQuery);
  url.searchParams.set("size", "20");
  url.searchParams.set("sort", "mostrecent");
  const response = await fetch(url, {
    headers: {
      Accept: "application/json",
      "User-Agent": "Sentinel-Threat-Detection/1.0",
    },
  });
  if (!response.ok) throw new Error(`Zenodo request failed (${response.status}).`);
  const payload = await response.json();
  return (payload.hits?.hits || []).map((record) => {
    const metadata = record.metadata || {};
    return {
      id: `zenodo-${record.id}`,
      title: metadata.title || `Zenodo record ${record.id}`,
      description: cleanHtml(metadata.description || ""),
      provider: "Zenodo",
      url: record.links?.self_html || `https://zenodo.org/records/${record.id}`,
      license: metadata.license?.id || "Check record license",
      keywords: metadata.keywords || [],
      ingestedAt: new Date(),
    };
  });
}

async function fetchHuggingFaceRows() {
  const rows = [];
  const pageSize = 100;

  for (let offset = 0; offset < config.hfDatasetMaxRows; offset += pageSize) {
    const url = new URL("https://datasets-server.huggingface.co/rows");
    url.searchParams.set("dataset", config.hfDatasetId);
    url.searchParams.set("config", config.hfDatasetConfig);
    url.searchParams.set("split", config.hfDatasetSplit);
    url.searchParams.set("offset", String(offset));
    url.searchParams.set("length", String(Math.min(pageSize, config.hfDatasetMaxRows - offset)));

    const response = await fetch(url);
    if (!response.ok) {
      throw new Error(`Hugging Face dataset request failed (${response.status}).`);
    }

    const payload = await response.json();
    rows.push(...(payload.rows || []));
    if (!payload.rows?.length) break;
  }

  return rows.map(({ row, row_idx: rowIndex }) => ({
    id: `hf-${config.hfDatasetId}-${rowIndex}`,
    title: `${config.hfDatasetId} row ${rowIndex}`,
    description: Object.values(row).filter((value) => typeof value === "string").join(" ").replace(/\s+/g, " ").trim(),
    provider: "Hugging Face",
    url: `https://huggingface.co/datasets/${config.hfDatasetId}`,
    license: "Check dataset card license",
    raw: row,
    ingestedAt: new Date(),
  }));
}

async function main() {
  if (!config.mongoUri) throw new Error("MONGODB_URI is required for ingestion.");
  const db = await getDb();
  const collection = db.collection("security_datasets");
  const [zenodoRecords, huggingFaceRecords] = await Promise.all([fetchZenodoRecords(), fetchHuggingFaceRows()]);
  const records = [...zenodoRecords, ...huggingFaceRecords].filter((record) => record.description.length > 20);
  if (!records.length) throw new Error("No usable dataset records were found.");
  const operations = records.map((record) => ({
    updateOne: {
      filter: { id: record.id },
      update: { $set: record },
      upsert: true,
    },
  }));
  const result = await collection.bulkWrite(operations, { ordered: false });
  await db.collection("dataset_ingestions").insertOne({
    startedAt: new Date(),
    sourceCounts: {
      zenodo: zenodoRecords.length,
      huggingFace: huggingFaceRecords.length,
    },
    imported: result.upsertedCount + result.modifiedCount,
    matched: result.matchedCount,
    providers: ["Zenodo", "Hugging Face"],
  });
  console.log(
    `Imported ${result.upsertedCount + result.modifiedCount} source-linked security records (${result.matchedCount} unchanged).`,
  );
}

main().catch((error) => {
  console.error(error);
  process.exitCode = 1;
}).finally(closeDb);
