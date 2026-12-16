import "dotenv/config";

export const config = {
  mongoUri: process.env.MONGODB_URI,
  mongoDb: process.env.MONGODB_DB || "sentinel_security",
  hfToken: process.env.HF_API_TOKEN,
  hfClassificationModel:
    process.env.HF_CLASSIFICATION_MODEL || "pirocheto/phishing-url",
  zenodoQuery: process.env.ZENODO_QUERY || "intrusion detection dataset",
  hfDatasetId:
    process.env.HF_DATASET_ID || "pirocheto/phishing-url",
  hfDatasetConfig: process.env.HF_DATASET_CONFIG || "default",
  hfDatasetSplit: process.env.HF_DATASET_SPLIT || "train",
  hfDatasetMaxRows: Number(process.env.HF_DATASET_MAX_ROWS || 500),
  allowedOrigins: (process.env.ALLOWED_ORIGINS || "http://localhost:5173")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean),
  port: Number(process.env.PORT || 3000),
};
