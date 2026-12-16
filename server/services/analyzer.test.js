import { describe, expect, it } from "vitest";
import { analyzeIndicator } from "./analyzer.js";

describe("analyzeIndicator", () => {
  it("flags credential-themed deceptive domains as high risk", async () => {
    const result = await analyzeIndicator("https://login-secure-account.example");

    expect(result.severity).toBe("high");
    expect(result.indicators).toContain("Credential-themed terms");
    expect(result.indicators).toContain("Deceptive subdomain");
  });

  it("rejects malformed indicators", async () => {
    const result = await analyzeIndicator("not a valid url");

    expect(result.label).toBe("Invalid indicator");
    expect(result.indicators).toContain("Malformed URL");
  });
});
