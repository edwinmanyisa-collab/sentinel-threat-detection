import { describe, expect, it, vi } from "vitest";

vi.mock("../db.js", () => ({
  getDb: vi.fn(async () => null),
}));

import { ingestNetworkEvents } from "./networkDetector.js";

describe("network detector", () => {
  it("classifies sensitive-port traffic as suspicious", async () => {
    const [result] = await ingestNetworkEvents([
      {
        id: "TEST-SENSITIVE-PORT",
        timestamp: new Date().toISOString(),
        sourceIp: "10.20.30.40",
        destinationIp: "192.0.2.10",
        protocol: "TCP",
        destinationPort: 445,
        bytesSent: 120_000,
        bytesReceived: 5_000,
        durationMs: 1_200,
        action: "allowed",
        flags: "SYN",
      },
    ]);

    expect(result.severity).toBe("high");
    expect(result.classification).toBe("suspicious");
    expect(result.indicators).toContain("Sensitive or commonly abused destination port");
  });

  it("detects a port scan from repeated destination ports", async () => {
    const timestamp = new Date();
    const events = Array.from({ length: 10 }, (_, index) => ({
      id: `TEST-SCAN-${index}`,
      timestamp: timestamp.toISOString(),
      sourceIp: "10.20.30.41",
      destinationIp: "192.0.2.20",
      protocol: "TCP",
      destinationPort: 1000 + index,
      bytesSent: 100,
      bytesReceived: 0,
      durationMs: 50,
      action: "blocked",
      flags: "SYN",
    }));

    const results = await ingestNetworkEvents(events);

    expect(results.at(-1).indicators).toContain(
      "Possible port scan: 10+ destinations in 5 minutes",
    );
    expect(results.at(-1).riskScore).toBeGreaterThanOrEqual(50);
  });
});
