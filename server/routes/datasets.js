import { Router } from "express";
import { getDb } from "../db.js";

const router = Router();

router.get("/", async (_request, response, next) => {
  try {
    const db = await getDb();
    if (!db) {
      return response.json({ configured: false, sources: [], latestIngestion: null });
    }

    const [sources, latestIngestion] = await Promise.all([
      db.collection("security_datasets").aggregate([
        { $group: { _id: "$provider", records: { $sum: 1 } } },
        { $project: { _id: 0, provider: "$_id", records: 1 } },
        { $sort: { provider: 1 } },
      ]).toArray(),
      db.collection("dataset_ingestions").findOne({}, {
        projection: { _id: 0 },
        sort: { startedAt: -1 },
      }),
    ]);

    return response.json({ configured: true, sources, latestIngestion });
  } catch (error) {
    return next(error);
  }
});

export default router;
