import express, { Request, Response } from "express";

const app = express();
const PORT = Number(process.env.PORT || 3000);

app.use(express.json());

let processedCount = 0;

app.get("/health", (_req: Request, res: Response) => {
  res.status(200).json({ status: "ok", processedCount });
});

app.post("/webhooks/payments", (req: Request, res: Response) => {
  const body = req.body as { event_id?: string; type?: string; data?: unknown };
  processedCount += 1;

  res.status(200).json({
    idempotent: false,
    duplicate: false,
    processedCount,
    event_id: body.event_id ?? null,
    type: body.type ?? "unknown",
    message: "Webhook event processed",
  });
});

app.listen(PORT, () => {
  console.log(`Baseline webhook server listening on http://localhost:${PORT}`);
});
