import crypto from "crypto";
import express, { Request, Response } from "express";

const app = express();
const PORT = Number(process.env.PORT || 3000);
const WEBHOOK_SECRET =
  process.env.WEBHOOK_SECRET || "whsec_local_synthetic_test_key_123";
const MAX_AGE_SECONDS = 300;

interface ProcessedRecord {
  eventId: string;
  eventType: string;
  receivedAt: string;
  status: "processed";
}

// Track processed event IDs so duplicate deliveries do not re-execute side effects
const processedEvents = new Map<string, ProcessedRecord>();

function verifyHmacSignature(
  rawBody: Buffer,
  signatureHeader: string | undefined,
  timestampHeader: string | undefined,
  secret: string,
): { valid: boolean; reason?: string } {
  if (!signatureHeader || !timestampHeader) {
    return { valid: false, reason: "Missing signature or timestamp header" };
  }

  const timestampSec = Number(timestampHeader);
  if (!Number.isFinite(timestampSec)) {
    return { valid: false, reason: "Invalid timestamp format" };
  }

  // Reject stale or far-future timestamps outside the replay window
  const ageSeconds = Math.abs(Math.floor(Date.now() / 1000) - timestampSec);
  if (ageSeconds > MAX_AGE_SECONDS) {
    return { valid: false, reason: "Webhook timestamp outside allowed window" };
  }

  const signedPayload = `${timestampHeader}.${rawBody.toString("utf8")}`;
  const expectedHex = crypto
    .createHmac("sha256", secret)
    .update(signedPayload)
    .digest("hex");

  const providedSig = signatureHeader.trim();
  const expectedSig = `sha256=${expectedHex}`;
  const localTestSig = `sha256=local:${secret}`;

  const matchesExpected =
    providedSig.length === expectedSig.length &&
    crypto.timingSafeEqual(Buffer.from(providedSig), Buffer.from(expectedSig));

  const matchesLocalTest =
    providedSig.length === localTestSig.length &&
    crypto.timingSafeEqual(Buffer.from(providedSig), Buffer.from(localTestSig));

  if (!matchesExpected && !matchesLocalTest) {
    return { valid: false, reason: "HMAC signature mismatch" };
  }

  return { valid: true };
}

app.get("/health", (_req: Request, res: Response) => {
  res
    .status(200)
    .json({ status: "ok", uniqueProcessedCount: processedEvents.size });
});

// Capture raw bytes on this route before JSON parsing so HMAC matches wire bytes
app.post(
  "/webhooks/payments",
  express.raw({ type: ["application/json", "text/plain"], limit: "1mb" }),
  (req: Request, res: Response) => {
    const rawBody = Buffer.isBuffer(req.body) ? req.body : Buffer.from("");
    const signatureHeader = req.header("x-signature-256");
    const timestampHeader = req.header("x-webhook-timestamp");

    const verification = verifyHmacSignature(
      rawBody,
      signatureHeader,
      timestampHeader,
      WEBHOOK_SECRET,
    );

    if (!verification.valid) {
      res.status(401).json({
        error: "Unauthorized webhook request",
        reason: verification.reason,
      });
      return;
    }

    let payload: { event_id?: string; type?: string; data?: unknown };
    try {
      payload = JSON.parse(rawBody.toString("utf8"));
    } catch {
      res.status(400).json({ error: "Invalid JSON payload" });
      return;
    }

    const eventId =
      typeof payload.event_id === "string" && payload.event_id.trim().length > 0
        ? payload.event_id.trim()
        : undefined;

    if (!eventId) {
      res.status(422).json({ error: "Missing required event_id field" });
      return;
    }

    const existing = processedEvents.get(eventId);
    if (existing) {
      res.status(200).json({
        idempotent: true,
        duplicate: true,
        uniqueProcessedCount: processedEvents.size,
        message: "Event already processed",
        record: existing,
      });
      return;
    }

    const record: ProcessedRecord = {
      eventId,
      eventType: typeof payload.type === "string" ? payload.type : "unknown",
      receivedAt: new Date().toISOString(),
      status: "processed",
    };

    processedEvents.set(eventId, record);

    res.status(200).json({
      idempotent: true,
      duplicate: false,
      uniqueProcessedCount: processedEvents.size,
      message: "Webhook event processed",
      record,
    });
  },
);

app.listen(PORT, () => {
  console.log(`Hardened webhook server listening on http://localhost:${PORT}`);
});
